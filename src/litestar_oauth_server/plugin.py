"""The Litestar side: endpoints, metadata documents and the bearer guard.

``OAuthPlugin(server)`` adds, with snake_case JSON as the RFCs define it:

- ``GET  /.well-known/oauth-authorization-server``  (RFC 8414)
- ``GET  /.well-known/oauth-protected-resource[/path]``  (RFC 9728), one per configured resource
- ``POST /oauth/register``  (RFC 7591), unless registration is disabled
- ``POST /oauth/token``  (RFC 6749: authorization_code, refresh_token, and the device grant)
- ``POST /oauth/revoke``  (RFC 7009)
- ``POST /oauth/device_authorization``  (RFC 8628), only when the device grant is on

With ``OAuthConfig.cimd_enabled`` the server metadata has
``client_id_metadata_document_supported: true`` (#8). No route is added for it.

The consent page and its approve endpoint stay in the host app, because the host owns the login.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import parse_qs, urlsplit

import msgspec
from litestar import Request, Response, get, post, route
from litestar.datastructures import Headers, MutableScopeHeaders
from litestar.exceptions import NotAuthorizedException
from litestar.middleware.rate_limit import RateLimitConfig
from litestar.plugins import InitPlugin

from litestar_oauth_server.models import (
    GRANT_AUTHORIZATION_CODE,
    GRANT_DEVICE_CODE,
    GRANT_REFRESH_TOKEN,
    OAuthError,
    TokenRequest,
    VerifiedToken,
)
from litestar_oauth_server.server import AuthorizationServer, OAuthConfig, normalize_resource

if TYPE_CHECKING:
    from litestar.config.app import AppConfig
    from litestar.connection import ASGIConnection
    from litestar.handlers import HTTPRouteHandler
    from litestar.handlers.base import BaseRouteHandler
    from litestar.types import ASGIApp, Message, Receive, Scope, Send

type BearerGuard = Callable[[ASGIConnection[Any, Any, Any, Any], BaseRouteHandler], Awaitable[None]]
"""A Litestar guard function; pass it in ``guards=[...]``."""

logger = logging.getLogger("litestar_oauth_server")

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_PREFLIGHT_MAX_AGE = "600"
_STATE_KEY = "litestar_oauth_server_token"


@dataclass(frozen=True, slots=True)
class AuthorizationServerMetadata:
    """RFC 8414 section 2, the subset a client needs."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    revocation_endpoint: str
    response_types_supported: tuple[str, ...]
    grant_types_supported: tuple[str, ...]
    code_challenge_methods_supported: tuple[str, ...]
    token_endpoint_auth_methods_supported: tuple[str, ...]
    scopes_supported: tuple[str, ...]
    registration_endpoint: str | None = None
    device_authorization_endpoint: str | None = None
    client_id_metadata_document_supported: bool = False
    authorization_response_iss_parameter_supported: bool = False


@dataclass(frozen=True, slots=True)
class ProtectedResourceMetadata:
    """RFC 9728 section 2."""

    resource: str
    authorization_servers: tuple[str, ...]
    scopes_supported: tuple[str, ...]
    bearer_methods_supported: tuple[str, ...]
    resource_name: str


@dataclass(frozen=True, slots=True)
class RegisterResponse:
    client_id: str
    client_name: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...]
    response_types: tuple[str, ...]
    token_endpoint_auth_method: str


@dataclass(frozen=True, slots=True)
class OAuthErrorBody:
    error: str
    error_description: str


class _RegisterRequest(msgspec.Struct, kw_only=True):
    """Unknown members are ignored: clients send many."""

    redirect_uris: tuple[str, ...] = ()
    client_name: str = ""
    grant_types: tuple[str, ...] = ()


def protected_resource_metadata_url(resource: str) -> str:
    """RFC 9728 section 3: insert the well-known segment between the host and the path."""
    parts = urlsplit(normalize_resource(resource))
    path = parts.path
    return f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource{path}"


def _error_response(error: OAuthError) -> Response[OAuthErrorBody]:
    return Response(
        OAuthErrorBody(error=error.error, error_description=error.description),
        status_code=error.status,
        media_type="application/json",
        headers=_NO_STORE,
    )


def _first(form: dict[str, list[str]], key: str) -> str:
    values = form.get(key, [])
    return values[0] if values else ""


def _cors_headers(origins: tuple[str, ...], origin: str) -> dict[str, str]:
    """The headers that let ``origin`` read a response, or none when it is not listed."""
    if "*" in origins:
        return {"Access-Control-Allow-Origin": "*"}
    if origin and origin in origins:
        return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
    return {}


def _cors_middleware(origins: tuple[str, ...]) -> list[Any]:
    """The middleware list that adds CORS headers to the handlers it wraps; empty without origins."""
    return [_cors_factory(origins)] if origins else []


def _cors_factory(origins: tuple[str, ...]) -> Callable[[ASGIApp], ASGIApp]:

    def factory(app: ASGIApp) -> ASGIApp:
        async def cors(scope: Scope, receive: Receive, send: Send) -> None:
            origin = Headers.from_scope(scope).get("origin", "")

            async def send_with_cors(message: Message) -> None:
                if message["type"] == "http.response.start":
                    message.setdefault("headers", [])
                    headers = MutableScopeHeaders.from_message(message)
                    for name, value in _cors_headers(origins, origin).items():
                        headers[name] = value
                await send(message)

            await app(scope, receive, send_with_cors)

        return cors

    return factory


def _rate_limit_middleware(
    limit: tuple[Literal["second", "minute", "hour", "day"], int] | None,
) -> list[Any]:
    """A per-address limit as middleware (#2); empty when ``limit`` is None."""
    if limit is None:
        return []
    return [RateLimitConfig(rate_limit=limit).middleware]


def _preflight_handler(
    path: str, methods: tuple[str, ...], origins: tuple[str, ...]
) -> HTTPRouteHandler:
    """Answer the CORS preflight for one OAuth path; 204 without headers for an unlisted origin."""

    @route(
        path,
        http_method="OPTIONS",
        status_code=204,
        sync_to_thread=False,
        include_in_schema=False,
        name=f"oauth_preflight:{path}",
    )
    def preflight(request: Request[Any, Any, Any]) -> Response[None]:
        headers = _cors_headers(origins, request.headers.get("origin", ""))
        if headers:
            requested = request.headers.get("access-control-request-headers", "")
            headers["Access-Control-Allow-Methods"] = ", ".join((*methods, "OPTIONS"))
            headers["Access-Control-Allow-Headers"] = requested or "content-type"
            headers["Access-Control-Max-Age"] = _PREFLIGHT_MAX_AGE
        return Response(None, status_code=204, headers=headers)

    return preflight


def _with_preflight(
    handlers: list[HTTPRouteHandler], origins: tuple[str, ...]
) -> list[HTTPRouteHandler]:
    """``handlers`` plus one preflight handler per path, listing the methods that path allows.

    The preflight handlers come first: a route made from a GET alone gets Litestar's own OPTIONS
    handler, and a second OPTIONS handler for the same path is then refused.
    """
    if not origins:
        return handlers
    methods_by_path: dict[str, tuple[str, ...]] = {}
    for handler in handlers:
        for path in handler.paths:
            methods_by_path[path] = tuple(sorted(handler.http_methods))
    preflights = [
        _preflight_handler(path, methods, origins) for path, methods in methods_by_path.items()
    ]
    return [*preflights, *handlers]


def _protected_resource_handler(
    config: OAuthConfig, resource: str, middleware: list[Any]
) -> HTTPRouteHandler:
    path = urlsplit(protected_resource_metadata_url(resource)).path

    @get(
        path,
        sync_to_thread=False,
        tags=["oauth"],
        name=f"oauth_protected_resource:{path}",
        middleware=middleware,
    )
    def handler() -> ProtectedResourceMetadata:
        return ProtectedResourceMetadata(
            resource=normalize_resource(resource),
            authorization_servers=(config.issuer,),
            scopes_supported=config.scopes_supported,
            bearer_methods_supported=("header",),
            resource_name=config.resource_name,
        )

    return handler


def _metadata_handler(server: AuthorizationServer, middleware: list[Any]) -> HTTPRouteHandler:
    config = server.config
    issuer = config.issuer.rstrip("/")

    @get(
        "/.well-known/oauth-authorization-server",
        sync_to_thread=False,
        tags=["oauth"],
        middleware=middleware,
    )
    def authorization_server_metadata() -> AuthorizationServerMetadata:
        return AuthorizationServerMetadata(
            issuer=config.issuer,
            authorization_endpoint=config.authorization_endpoint,
            token_endpoint=f"{issuer}/oauth/token",
            revocation_endpoint=f"{issuer}/oauth/revoke",
            registration_endpoint=f"{issuer}/oauth/register"
            if config.registration_enabled
            else None,
            response_types_supported=("code",),
            grant_types_supported=(
                (GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, GRANT_DEVICE_CODE)
                if server.device_enabled
                else (GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN)
            ),
            device_authorization_endpoint=f"{issuer}/oauth/device_authorization"
            if server.device_enabled
            else None,
            code_challenge_methods_supported=("S256",),
            token_endpoint_auth_methods_supported=("none",),
            scopes_supported=config.scopes_supported,
            client_id_metadata_document_supported=server.cimd_enabled,
            # RFC 9207: the CIMD draft (section 7) demands ``iss`` in the authorization response.
            authorization_response_iss_parameter_supported=server.cimd_enabled,
        )

    return authorization_server_metadata


def _device_handler(server: AuthorizationServer, middleware: list[Any]) -> HTTPRouteHandler:
    config = server.config

    @post(
        "/oauth/device_authorization",
        status_code=200,
        tags=["oauth"],
        middleware=[*middleware, *_rate_limit_middleware(config.device_authorization_rate_limit)],
    )
    async def device_authorization(request: Request[Any, Any, Any]) -> Response[Any]:
        # RFC 8628 section 3.1: urlencoded, like the token endpoint.
        form = parse_qs((await request.body()).decode(errors="replace"))
        try:
            issued = await server.start_device_authorization(
                client_id=_first(form, "client_id"),
                scope=_first(form, "scope"),
                resource=_first(form, "resource"),
            )
        except OAuthError as exc:
            return _error_response(exc)
        return Response(issued, status_code=200, media_type="application/json", headers=_NO_STORE)

    return device_authorization


def build_route_handlers(
    server: AuthorizationServer, *, cors: bool = True
) -> list[HTTPRouteHandler]:
    """The OAuth route handlers for ``server``. ``OAuthPlugin`` registers them.

    With ``cors`` true and ``config.cors_origins`` set, each route also answers CORS, and each path
    gets a preflight handler. ``OAuthPlugin`` passes false when the app has its own
    ``cors_config``.
    """
    config = server.config
    origins = config.cors_origins if cors else ()
    middleware = _cors_middleware(origins)

    @post(
        "/oauth/register",
        status_code=201,
        tags=["oauth"],
        middleware=[*middleware, *_rate_limit_middleware(config.register_rate_limit)],
    )
    async def register(request: Request[Any, Any, Any]) -> Response[Any]:
        try:
            body = msgspec.json.decode(await request.body(), type=_RegisterRequest)
        except msgspec.DecodeError as exc:
            return _error_response(
                OAuthError("invalid_client_metadata", f"malformed request: {exc}")
            )
        try:
            client = await server.register_client(
                client_name=body.client_name,
                redirect_uris=body.redirect_uris,
                grant_types=body.grant_types,
            )
        except OAuthError as exc:
            return _error_response(exc)
        return Response(
            RegisterResponse(
                client_id=client.client_id,
                client_name=client.client_name,
                redirect_uris=client.redirect_uris,
                grant_types=client.grant_types,
                response_types=("code",) if GRANT_AUTHORIZATION_CODE in client.grant_types else (),
                token_endpoint_auth_method="none",  # noqa: S106 (RFC 7591 value, not a secret)
            ),
            status_code=201,
            media_type="application/json",
            headers=_NO_STORE,
        )

    @post("/oauth/token", status_code=200, tags=["oauth"], middleware=middleware)
    async def token(request: Request[Any, Any, Any]) -> Response[Any]:
        # RFC 6749 section 4.1.3: urlencoded. Parsed by hand so every failure is an OAuth error
        # object and never a framework validation page.
        form = parse_qs((await request.body()).decode(errors="replace"))
        token_request = TokenRequest(
            grant_type=_first(form, "grant_type"),
            code=_first(form, "code"),
            redirect_uri=_first(form, "redirect_uri"),
            client_id=_first(form, "client_id"),
            code_verifier=_first(form, "code_verifier"),
            resource=_first(form, "resource"),
            refresh_token=_first(form, "refresh_token"),
            device_code=_first(form, "device_code"),
            client_authentication=bool(
                _first(form, "client_secret")
                or _first(form, "client_assertion")
                or request.headers.get("authorization")
            ),
        )
        try:
            issued = await server.exchange(token_request)
        except OAuthError as exc:
            return _error_response(exc)
        return Response(issued, status_code=200, media_type="application/json", headers=_NO_STORE)

    @post("/oauth/revoke", status_code=200, tags=["oauth"], middleware=middleware)
    async def revoke(request: Request[Any, Any, Any]) -> Response[None]:
        form = parse_qs((await request.body()).decode(errors="replace"))
        value = _first(form, "token")
        if value:
            await server.revoke(value)
        return Response(None, status_code=200, headers=_NO_STORE)

    handlers: list[HTTPRouteHandler] = [_metadata_handler(server, middleware), token, revoke]
    if config.registration_enabled:
        handlers.append(register)
    if server.device_enabled:
        handlers.append(_device_handler(server, middleware))
    handlers.extend(_protected_resource_handler(config, r, middleware) for r in config.resources)
    return _with_preflight(handlers, origins)


@dataclass(eq=False, slots=True)
class OAuthPlugin(InitPlugin):
    """Add the OAuth endpoints to a Litestar app. Hashable by identity, as Litestar requires."""

    server: AuthorizationServer

    def on_app_init(self, app_config: AppConfig) -> AppConfig:
        own_cors = app_config.cors_config is not None
        if own_cors and self.server.config.cors_origins:
            logger.warning(
                "OAuthConfig.cors_origins is ignored: the app has its own cors_config, "
                "which answers first. Add the origins to that list."
            )
        app_config.route_handlers.extend(build_route_handlers(self.server, cors=not own_cors))
        return app_config


LitestarOAuth = OAuthPlugin
"""The old name of ``OAuthPlugin``, kept so existing imports keep working."""


def bearer_guard(
    server: AuthorizationServer,
    resource: str,
    *,
    scope: str = "",
    reject_query_token: bool = True,
) -> BearerGuard:
    """A Litestar guard for routes served at ``resource``.

    Rejects with 401 and ``WWW-Authenticate: Bearer resource_metadata=...`` (RFC 9728) when the
    token is missing, wrong, expired or for another resource. Rejects with 403 when ``scope`` is
    given and the token lacks it. Rejects with 400 ``invalid_request`` when there is no
    ``Authorization`` header and the token is in the ``access_token`` query parameter, which
    OAuth 2.1 does not allow (#10). Pass ``reject_query_token=False`` on a route that uses an
    ``access_token`` query parameter for something else: MCP clients start OAuth discovery only
    on a 401. On success the ``VerifiedToken`` is available through
    ``verified_token(connection)``.
    """
    metadata_url = protected_resource_metadata_url(resource)

    async def guard(
        connection: ASGIConnection[Any, Any, Any, Any], _handler: BaseRouteHandler
    ) -> None:
        header = connection.headers.get("authorization", "")
        scheme, _, value = header.partition(" ")
        challenge = f'Bearer resource_metadata="{metadata_url}"'
        if scheme.lower() != "bearer" or not value.strip():
            if reject_query_token and not header and connection.query_params.get("access_token"):
                detail = "send the access token in the Authorization header, not the query string"
                raise NotAuthorizedException(
                    detail=detail,
                    status_code=400,
                    headers={
                        "WWW-Authenticate": f'{challenge}, error="invalid_request", '
                        f'error_description="{detail}"'
                    },
                )
            raise NotAuthorizedException(
                detail="bearer token required", headers={"WWW-Authenticate": challenge}
            )
        verified = await server.verify(value.strip(), resource)
        if verified is None:
            raise NotAuthorizedException(
                detail="invalid token",
                headers={"WWW-Authenticate": f'{challenge}, error="invalid_token"'},
            )
        if scope and not verified.has_scope(scope):
            raise NotAuthorizedException(
                detail="insufficient scope",
                status_code=403,
                headers={"WWW-Authenticate": f'{challenge}, error="insufficient_scope"'},
            )
        connection.scope["state"][_STATE_KEY] = verified

    return guard


def verified_token(connection: ASGIConnection[Any, Any, Any, Any]) -> VerifiedToken:
    """The token ``bearer_guard`` verified for this request."""
    found = connection.scope["state"].get(_STATE_KEY)
    if not isinstance(found, VerifiedToken):
        raise TypeError("verified_token() called on a route without bearer_guard")
    return found
