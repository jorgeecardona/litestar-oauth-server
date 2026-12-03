"""Client ID Metadata Documents: a ``client_id`` that is an https URL (#8).

The fetcher is a fake here. ``tests/test_cimd_fetch.py`` covers the real one.
"""

import json
import logging
import subprocess
import sys
import textwrap
from collections.abc import Sequence
from dataclasses import replace
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx
import pytest
from litestar import Litestar
from litestar.testing import TestClient

from litestar_oauth_server import (
    GRANT_DEVICE_CODE,
    Approval,
    AuthorizationRequest,
    AuthorizationServer,
    FetchedMetadata,
    LitestarOAuth,
    MetadataFetchError,
    OAuthConfig,
    OAuthError,
    TokenRequest,
    in_memory_stores,
)
from litestar_oauth_server.cimd import client_id_url_problem
from litestar_oauth_server.cimd_fetch import HttpxMetadataFetcher
from litestar_oauth_server.server import pkce_challenge
from tests.conftest import RESOURCE, VERIFIER, Clock

URL = "https://client.example/oauth/metadata.json"
REDIRECT = "http://127.0.0.1:3000/callback"
READ = Approval(subject="u1", scopes=("things:read",), binding="company:1")
INVALID = "the client metadata document is not valid"
NOT_FETCHED = "the client metadata document could not be fetched"
BAD_URL = "client_id is not a usable Client Identifier URL"


def document(url: str = URL, **over: Any) -> dict[str, Any]:
    """The example document of the MCP spec, for ``url``."""
    base: dict[str, Any] = {
        "client_id": url,
        "client_name": "Example MCP Client",
        "client_uri": "https://app.example.com",
        "logo_uri": "https://app.example.com/logo.png",
        "redirect_uris": [REDIRECT, "http://localhost:3000/callback"],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    base.update(over)
    return {key: value for key, value in base.items() if value is not None}


class FakeFetcher:
    """Serves documents from a dict and counts the fetches of each URL."""

    def __init__(self) -> None:
        self.answers: dict[str, bytes | Exception] = {}
        self.cache_control = ""
        self.age = 0
        self.calls: list[str] = []
        self.gate: anyio.Event | None = None

    def serve(self, body: dict[str, Any] | bytes | Exception, url: str = URL) -> None:
        self.answers[url] = json.dumps(body).encode() if isinstance(body, dict) else body

    async def __call__(self, url: str) -> FetchedMetadata:
        self.calls.append(url)
        if self.gate is not None:
            await self.gate.wait()
        answer = self.answers[url]
        if isinstance(answer, Exception):
            raise answer
        return FetchedMetadata(body=answer, cache_control=self.cache_control, age=self.age)


@pytest.fixture
def fetcher() -> FakeFetcher:
    fake = FakeFetcher()
    fake.serve(document())
    return fake


@pytest.fixture
def cimd_config(config: OAuthConfig) -> OAuthConfig:
    return replace(config, cimd_enabled=True)


@pytest.fixture
def server(cimd_config: OAuthConfig, clock: Clock, fetcher: FakeFetcher) -> AuthorizationServer:
    return AuthorizationServer(
        config=cimd_config, stores=in_memory_stores(), now=clock, metadata_fetcher=fetcher
    )


def authorization(client_id: str = URL, redirect_uri: str = REDIRECT) -> AuthorizationRequest:
    return AuthorizationRequest(
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=pkce_challenge(VERIFIER),
        code_challenge_method="S256",
        state="xyz",
        resource=RESOURCE,
    )


def code_request(code: str, client_id: str = URL, **over: Any) -> TokenRequest:
    return TokenRequest(
        grant_type="authorization_code",
        code=code,
        redirect_uri=REDIRECT,
        client_id=client_id,
        code_verifier=VERIFIER,
        resource=RESOURCE,
        **over,
    )


async def refused(server: AuthorizationServer, client_id: str = URL) -> OAuthError:
    with pytest.raises(OAuthError) as excinfo:
        await server.validate_request(authorization(client_id))
    return excinfo.value


# -- the flow -------------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_url_client_id_runs_the_whole_flow(
    server: AuthorizationServer, fetcher: FakeFetcher
) -> None:
    client = await server.validate_request(authorization())
    assert client.client_id == URL
    assert client.metadata_document
    assert client.client_name == "Example MCP Client"
    assert client.client_uri == "https://app.example.com"
    assert client.logo_uri == "https://app.example.com/logo.png"
    assert client.grant_types == ("authorization_code",)

    redirect = await server.approve(authorization(), READ)
    query = parse_qs(urlsplit(redirect).query)
    assert query["iss"] == ["https://api.example.com"]  # RFC 9207, draft section 7
    issued = await server.exchange(code_request(query["code"][0]))
    verified = await server.verify(issued.access_token, RESOURCE)
    assert verified is not None and verified.client_id == URL

    refreshed = await server.exchange(
        TokenRequest(grant_type="refresh_token", refresh_token=issued.refresh_token, client_id=URL)
    )
    assert refreshed.access_token != issued.access_token
    assert (await server.list_grants("u1"))[0].client_name == "Example MCP Client"

    assert fetcher.calls == [URL]  # one fetch served every step
    assert await server.stores.clients.get(URL) is None  # the document is not persisted


@pytest.mark.anyio
async def test_it_is_off_by_default(config: OAuthConfig, fetcher: FakeFetcher) -> None:
    server = AuthorizationServer(config=config, stores=in_memory_stores(), metadata_fetcher=fetcher)
    assert not server.cimd_enabled
    error = await refused(server)
    assert error.error == "invalid_client"
    assert fetcher.calls == []

    redirect = await server.approve(
        authorization(
            (await server.add_client(client_name="x", redirect_uris=(REDIRECT,))).client_id
        ),
        READ,
    )
    assert "iss" not in parse_qs(urlsplit(redirect).query)


@pytest.mark.anyio
async def test_the_redirect_uri_of_the_request_must_be_in_the_document(
    server: AuthorizationServer,
) -> None:
    with pytest.raises(OAuthError, match="redirect_uri is not registered"):
        await server.validate_request(authorization(redirect_uri="https://evil.example/cb"))
    # A loopback URI may differ in port, as for a registered client.
    await server.validate_request(authorization(redirect_uri="http://127.0.0.1:51234/callback"))


@pytest.mark.anyio
async def test_a_client_in_the_store_is_used_without_a_fetch(
    server: AuthorizationServer, fetcher: FakeFetcher
) -> None:
    await server.add_client(client_name="Pre-registered", redirect_uris=(REDIRECT,), client_id=URL)
    client = await server.validate_request(authorization())
    assert client.client_name == "Pre-registered"
    assert not client.metadata_document
    assert fetcher.calls == []


@pytest.mark.anyio
async def test_a_public_client_that_sends_authentication_is_refused(
    server: AuthorizationServer,
) -> None:
    code = parse_qs(urlsplit(await server.approve(authorization(), READ)).query)["code"][0]
    with pytest.raises(OAuthError) as excinfo:
        await server.exchange(code_request(code, client_authentication=True))
    assert excinfo.value.error == "invalid_client"
    assert await server.exchange(code_request(code))  # the refusal did not burn the code


@pytest.mark.anyio
async def test_describe_client_resolves_a_url(server: AuthorizationServer) -> None:
    assert (await server.describe_client(URL)).client_name == "Example MCP Client"


@pytest.mark.anyio
async def test_list_grants_never_fetches(
    cimd_config: OAuthConfig, clock: Clock, fetcher: FakeFetcher
) -> None:
    stores = in_memory_stores()
    first = AuthorizationServer(
        config=cimd_config, stores=stores, now=clock, metadata_fetcher=fetcher
    )
    code = parse_qs(urlsplit(await first.approve(authorization(), READ)).query)["code"][0]
    await first.exchange(code_request(code))

    # Another process: same stores, empty cache.
    other_fetcher = FakeFetcher()
    other = AuthorizationServer(
        config=cimd_config, stores=stores, now=clock, metadata_fetcher=other_fetcher
    )
    assert (await other.list_grants("u1"))[0].client_name == URL
    assert other_fetcher.calls == []


@pytest.mark.anyio
async def test_a_document_may_ask_for_the_device_grant(
    config: OAuthConfig, clock: Clock, fetcher: FakeFetcher
) -> None:
    device_config = replace(
        config, cimd_enabled=True, device_verification_uri="https://app.example.com/device"
    )
    server = AuthorizationServer(
        config=device_config, stores=in_memory_stores(), now=clock, metadata_fetcher=fetcher
    )
    with pytest.raises(OAuthError) as excinfo:  # the example document did not ask for it
        await server.start_device_authorization(client_id=URL)
    assert excinfo.value.error == "unauthorized_client"

    cli = "https://client.example/cli.json"
    fetcher.serve(document(cli, grant_types=[GRANT_DEVICE_CODE], redirect_uris=None), cli)
    started = await server.start_device_authorization(client_id=cli, scope="things:read")
    assert (await server.describe_device(started.user_code)).client_name == "Example MCP Client"


# -- the URL --------------------------------------------------------------------------------------

BAD_URLS = [
    "https://client.example",  # no path
    "https://client.example/",  # the path is /
    "https://user@client.example/metadata.json",  # userinfo
    "https://user:secret@client.example/metadata.json",
    "https://client.example/metadata.json#fragment",
    "https://client.example/metadata.json?version=2",  # query: refused here, SHOULD NOT there
    "https://client.example/a/./metadata.json",
    "https://client.example/a/../metadata.json",
    "https://client.example/..",
    "https://client.example/a/%2e%2e/metadata.json",  # an encoded dot segment
    "https://client.example/a/%2E/metadata.json",
    "https://client.example/a%2f..%2fmetadata.json",  # an encoded slash hides the segment
    "https://client.example/a%5c..%5cmetadata.json",
    "https://client.example/%zz",
    "https://client.example/meta data.json",
    "https://client.example/metadata.json\n",
    "https://client.example\\@evil.example/metadata.json",
    "https://client.example./metadata.json",  # a trailing dot would pass the own-host check
    "https://[2606:4700::1111]/metadata.json",
    "https://client.example:0/metadata.json",
    "https://client.example:99999/metadata.json",
    "https://clïent.example/metadata.json",
    "HTTPS://client.example/metadata.json",
    "https://client.example/" + "a" * 2048,
]


@pytest.mark.parametrize("url", BAD_URLS)
def test_urls_outside_the_rules_have_a_problem(url: str) -> None:
    assert client_id_url_problem(url) is not None


@pytest.mark.parametrize(
    "url",
    [
        URL,
        "https://claude.ai/oauth/claude-code-client-metadata",
        "https://client.example:8443/metadata.json",
        "https://client.example:443/client",
        "https://client.example/a/b/c/",
        "https://client.example/~user/client%20id.json",
    ],
)
def test_urls_inside_the_rules_have_none(url: str) -> None:
    assert client_id_url_problem(url) is None


@pytest.mark.anyio
@pytest.mark.parametrize("url", BAD_URLS)
async def test_a_bad_url_is_refused_without_a_fetch(
    server: AuthorizationServer, fetcher: FakeFetcher, url: str
) -> None:
    error = await refused(server, url)
    assert error.error == "invalid_client"
    assert fetcher.calls == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "url",
    [
        "http://client.example/metadata.json",
        "ftp://client.example/metadata.json",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "oc_not_a_url",
    ],
)
async def test_another_scheme_is_an_unknown_client(
    server: AuthorizationServer, fetcher: FakeFetcher, url: str
) -> None:
    assert (await refused(server, url)).error == "invalid_client"
    assert fetcher.calls == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com/mcp",  # the resource itself
        "https://api.example.com/client.json",  # the issuer's host
        "https://API.example.com/client.json",
        "https://app.example.com/client.json",  # the host of the consent page
    ],
)
async def test_the_servers_own_names_are_never_fetched(
    server: AuthorizationServer, fetcher: FakeFetcher, url: str
) -> None:
    fetcher.serve(document(url), url)
    error = await refused(server, url)
    assert (error.error, error.description) == ("invalid_client", BAD_URL)
    assert fetcher.calls == []


@pytest.mark.anyio
async def test_allowed_hosts_limits_where_documents_come_from(
    cimd_config: OAuthConfig, fetcher: FakeFetcher
) -> None:
    server = AuthorizationServer(
        config=replace(cimd_config, cimd_allowed_hosts=("Claude.ai",)),
        stores=in_memory_stores(),
        metadata_fetcher=fetcher,
    )
    assert (await refused(server)).description == BAD_URL
    assert fetcher.calls == []
    allowed = "https://claude.ai/oauth/claude-code-client-metadata"
    fetcher.serve(document(allowed), allowed)
    assert (await server.validate_request(authorization(allowed))).client_id == allowed


# -- the document ---------------------------------------------------------------------------------

REFUSED_DOCUMENTS: dict[str, dict[str, Any] | bytes] = {
    "client_id differs": document("https://other.example/oauth/metadata.json"),
    "client_id with a slash more": document(URL + "/"),
    "client_id in another case": document(URL.replace("client.example", "Client.Example")),
    "client_id with the default port": document(URL.replace(".example/", ".example:443/")),
    "no client_id": document(client_id=None),
    "client_id is not a string": document(client_id=["x"]),
    "client_secret": document(client_secret="s3cret"),
    "empty client_secret": document(client_secret=""),
    "client_secret_expires_at": document(client_secret_expires_at=0),
    "client_secret_basic": document(token_endpoint_auth_method="client_secret_basic"),
    "client_secret_post": document(token_endpoint_auth_method="client_secret_post"),
    "client_secret_jwt": document(token_endpoint_auth_method="client_secret_jwt"),
    "a secret method in the list": document(
        token_endpoint_auth_method=None,
        token_endpoint_auth_methods_supported=["none", "client_secret_post"],
    ),
    "only private_key_jwt": document(
        token_endpoint_auth_method=None,
        token_endpoint_auth_methods_supported=["private_key_jwt"],
        jwks_uri="https://client.example/jwks.json",
    ),
    "private_key_jwt as the single method": document(token_endpoint_auth_method="private_key_jwt"),
    "the single method is not in the list": document(
        token_endpoint_auth_method="none",
        token_endpoint_auth_methods_supported=["private_key_jwt"],
    ),
    "an empty method list": document(token_endpoint_auth_methods_supported=[]),
    "the method is not a string": document(token_endpoint_auth_method=1),
    "jwks and jwks_uri": document(jwks={"keys": []}, jwks_uri="https://client.example/jwks.json"),
    "a private key in jwks": document(jwks={"keys": [{"kty": "EC", "d": "secret"}]}),
    "a symmetric key in jwks": document(jwks={"keys": [{"kty": "oct", "k": "secret"}]}),
    "jwks is not an object": document(jwks="x"),
    "no redirect_uris": document(redirect_uris=None),
    "empty redirect_uris": document(redirect_uris=[]),
    "redirect_uris is a string": document(redirect_uris=REDIRECT),
    "a redirect URI is not a string": document(redirect_uris=[REDIRECT, 5]),
    "plain http redirect": document(redirect_uris=["http://evil.example/cb"]),
    "redirect with a fragment": document(redirect_uris=["https://client.example/cb#x"]),
    "custom scheme redirect": document(redirect_uris=["myapp://callback"]),
    "javascript redirect": document(redirect_uris=["javascript:alert(1)"]),
    "redirect that does not parse": document(redirect_uris=["https://["]),
    "loopback redirect that does not parse": document(redirect_uris=["http://[::1"]),
    "redirect with a line break": document(
        redirect_uris=["https://client.example/cb\r\nSet-Cookie: x=1"]
    ),
    "redirect with userinfo": document(redirect_uris=["https://good.example@evil.example/cb"]),
    "redirect with a space": document(redirect_uris=["https://client.example/ cb"]),
    "redirect with a surrogate": b'{"client_id": "'
    + URL.encode()
    + b'", "client_name": "x", "redirect_uris": ["https://client.example/\\ud800"]}',
    "too many redirect URIs": document(
        redirect_uris=[f"https://client.example/{n}" for n in range(21)]
    ),
    "a very long redirect URI": document(redirect_uris=["https://client.example/" + "a" * 2048]),
    "no client_name": document(client_name=None),
    "blank client_name": document(client_name="  "),
    "client_name is a number": document(client_name=7),
    "client_name too long": document(client_name="n" * 256),
    "client_name with a control character": document(client_name="Good\nApp"),
    "client_name with a direction override": document(client_name="Good\u202eApp"),
    "client_name with a surrogate": b'{"client_id": "'
    + URL.encode()
    + b'", "client_name": "\\ud800evil", "redirect_uris": ["http://127.0.0.1:3000/callback"]}',
    "client_name with a private use character": document(client_name="Good\ue000App"),
    "client_uri that does not parse": document(client_uri="https://["),
    "logo that does not parse": document(logo_uri="https://[zz]/x"),
    "javascript logo": document(logo_uri="javascript:alert(1)"),
    "http logo": document(logo_uri="http://app.example.com/logo.png"),
    "logo with markup": document(logo_uri='https://app.example.com/"><script>'),
    "client_uri is not a string": document(client_uri={"href": "https://app.example.com"}),
    "tos_uri is a data URL": document(tos_uri="data:text/html,hello"),
    "grant_types is a string": document(grant_types="authorization_code"),
    "no grant we support": document(grant_types=["client_credentials"]),
    "only the refresh grant": document(grant_types=["refresh_token"]),
    "no response type we support": document(response_types=["token"]),
    "response_types is a string": document(response_types="code"),
    "an array": b"[]",
    "a string": b'"https://client.example/oauth/metadata.json"',
    "not JSON": b"<html>hello</html>",
    "empty": b"",
    "not UTF-8": b'{"client_id": "\xff"}',
    "a member twice": (
        b'{"client_id": "https://evil.example/x", "client_id": "' + URL.encode() + b'"}'
    ),
    "NaN": b'{"client_id": "' + URL.encode() + b'", "x": NaN}',
    "nested too deep": b"[" * 5000,
}


@pytest.mark.anyio
@pytest.mark.parametrize("name", REFUSED_DOCUMENTS)
async def test_a_refused_document_is_invalid_client(
    server: AuthorizationServer, fetcher: FakeFetcher, name: str
) -> None:
    fetcher.serve(REFUSED_DOCUMENTS[name])
    error = await refused(server)
    assert (error.error, error.description, error.status) == ("invalid_client", INVALID, 400)

    # The token endpoint gives the same answer (draft section 6.1).
    with pytest.raises(OAuthError) as excinfo:
        await server.exchange(code_request("any"))
    assert (excinfo.value.error, excinfo.value.description) == ("invalid_client", INVALID)


ACCEPTED_DOCUMENTS: dict[str, dict[str, Any]] = {
    "the MCP example": document(),
    "no auth method means none": document(token_endpoint_auth_method=None),
    "none beside private_key_jwt": document(
        token_endpoint_auth_method=None,
        token_endpoint_auth_methods_supported=["none", "private_key_jwt"],
        jwks_uri="https://client.example/jwks.json",
    ),
    "public keys only": document(
        jwks={"keys": [{"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}]}
    ),
    "no grant_types and no response_types": document(grant_types=None, response_types=None),
    "members we do not know": document(scope="a b", contacts=["x@client.example"], extra={"a": 1}),
    "no informative URIs": document(client_uri=None, logo_uri=None),
}


@pytest.mark.anyio
@pytest.mark.parametrize("name", ACCEPTED_DOCUMENTS)
async def test_an_accepted_document_gives_a_public_client(
    server: AuthorizationServer, fetcher: FakeFetcher, name: str
) -> None:
    fetcher.serve(ACCEPTED_DOCUMENTS[name])
    client = await server.validate_request(authorization())
    assert client.metadata_document
    assert client.redirect_uris == (REDIRECT, "http://localhost:3000/callback")


@pytest.mark.anyio
async def test_grant_types_are_cut_to_what_the_server_supports(
    server: AuthorizationServer, fetcher: FakeFetcher
) -> None:
    grants = ["authorization_code", "refresh_token", "client_credentials", GRANT_DEVICE_CODE]
    fetcher.serve(document(grant_types=grants))
    client = await server.validate_request(authorization())
    # The device grant is off on this server.
    assert client.grant_types == ("authorization_code", "refresh_token")


# -- nothing internal leaks -----------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_refused_fetch_shows_no_internal_detail(
    server: AuthorizationServer, fetcher: FakeFetcher, caplog: pytest.LogCaptureFixture
) -> None:
    fetcher.serve(MetadataFetchError("the host resolves to 10.1.2.3, which is not public"))
    with caplog.at_level(logging.INFO, logger="litestar_oauth_server.cimd"):
        error = await refused(server)
    assert (error.error, error.description, error.status) == ("invalid_client", NOT_FETCHED, 400)
    assert "10.1.2.3" not in str(error)
    assert "10.1.2.3" in caplog.text  # the operator can still see why


@pytest.mark.anyio
async def test_a_fetcher_that_crashes_shows_no_exception_text(
    server: AuthorizationServer, fetcher: FakeFetcher, caplog: pytest.LogCaptureFixture
) -> None:
    fetcher.serve(RuntimeError("password=hunter2 at 10.9.9.9"))
    with caplog.at_level(logging.INFO, logger="litestar_oauth_server.cimd"):
        error = await refused(server)
    assert (error.error, error.status) == ("temporarily_unavailable", 503)
    assert "hunter2" not in str(error)
    assert "hunter2" not in caplog.text


# -- the cache ------------------------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("cache_control", "age", "lifetime"),
    [
        ("", 0, timedelta(minutes=5)),  # no header: the minimum
        ("max-age=3600", 0, timedelta(hours=1)),
        ("public, max-age=3600", 600, timedelta(minutes=50)),  # Age counts
        ("max-age=10", 0, timedelta(minutes=5)),  # below the minimum
        ("max-age=0", 0, timedelta(minutes=5)),
        ("max-age=31536000", 0, timedelta(hours=24)),  # above the maximum
        ("no-store", 0, timedelta(minutes=5)),
        ("no-cache, max-age=3600", 0, timedelta(minutes=5)),
        ("max-age=abc", 0, timedelta(minutes=5)),
        ("max-age=\u00b2", 0, timedelta(minutes=5)),  # a digit for str.isdigit, not for int
        ("max-age=" + "9" * 5000, 0, timedelta(minutes=5)),  # past the int text limit
        ("max-age=999999999", 0, timedelta(hours=24)),
    ],
)
async def test_the_cache_time_comes_from_max_age_within_the_bounds(  # noqa: PLR0913, PLR0917
    server: AuthorizationServer,
    fetcher: FakeFetcher,
    clock: Clock,
    cache_control: str,
    age: int,
    lifetime: timedelta,
) -> None:
    fetcher.cache_control, fetcher.age = cache_control, age
    await server.describe_client(URL)
    clock.advance(lifetime - timedelta(seconds=1))
    await server.describe_client(URL)
    assert len(fetcher.calls) == 1
    clock.advance(timedelta(seconds=1))
    await server.describe_client(URL)
    assert len(fetcher.calls) == 2


@pytest.mark.anyio
async def test_a_changed_document_is_seen_after_the_cache_time(
    server: AuthorizationServer, fetcher: FakeFetcher, clock: Clock
) -> None:
    await server.validate_request(authorization())
    fetcher.serve(document(redirect_uris=["https://client.example/new"]))
    await server.validate_request(authorization())  # still the old document
    clock.advance(timedelta(minutes=5))
    with pytest.raises(OAuthError, match="redirect_uri is not registered"):
        await server.validate_request(authorization())


@pytest.mark.anyio
async def test_a_failure_is_not_fetched_again_at_once(
    server: AuthorizationServer, fetcher: FakeFetcher, clock: Clock
) -> None:
    fetcher.serve(document(client_secret="x"))
    for _ in range(5):
        assert (await refused(server)).description == INVALID
    assert len(fetcher.calls) == 1

    fetcher.serve(document())
    clock.advance(timedelta(seconds=59))
    assert (await refused(server)).description == INVALID
    clock.advance(timedelta(seconds=1))
    await server.validate_request(authorization())  # a failure is not kept longer than that
    assert len(fetcher.calls) == 2


@pytest.mark.anyio
async def test_a_network_failure_keeps_the_document_we_had(
    server: AuthorizationServer, fetcher: FakeFetcher, clock: Clock
) -> None:
    await server.validate_request(authorization())
    fetcher.serve(MetadataFetchError("timeout", transient=True))
    clock.advance(timedelta(hours=1))
    assert (await server.validate_request(authorization())).client_id == URL
    # Not past the maximum cache time counted from the last good fetch.
    clock.advance(timedelta(hours=23))
    error = await refused(server)
    assert (error.error, error.status) == ("temporarily_unavailable", 503)


@pytest.mark.anyio
async def test_a_network_failure_with_no_document_is_503(
    server: AuthorizationServer, fetcher: FakeFetcher
) -> None:
    fetcher.serve(MetadataFetchError("timeout", transient=True))
    error = await refused(server)
    assert (error.error, error.description, error.status) == (
        "temporarily_unavailable",
        NOT_FETCHED,
        503,
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "bad", [MetadataFetchError("status 404"), json.dumps(document(client_name=None)).encode()]
)
async def test_a_refusal_ends_the_document_we_had(
    server: AuthorizationServer, fetcher: FakeFetcher, clock: Clock, bad: Exception | bytes
) -> None:
    await server.validate_request(authorization())
    fetcher.serve(bad)
    clock.advance(timedelta(minutes=5))
    assert (await refused(server)).error == "invalid_client"


@pytest.mark.anyio
async def test_the_cache_is_bounded(
    cimd_config: OAuthConfig, clock: Clock, fetcher: FakeFetcher
) -> None:
    server = AuthorizationServer(
        config=replace(cimd_config, cimd_cache_size=2),
        stores=in_memory_stores(),
        now=clock,
        metadata_fetcher=fetcher,
    )
    urls = [f"https://client.example/{n}.json" for n in range(3)]
    for url in urls:
        fetcher.serve(document(url), url)
        await server.describe_client(url)
    await server.describe_client(urls[2])
    await server.describe_client(urls[1])
    assert len(fetcher.calls) == 3
    await server.describe_client(urls[0])  # pushed out by the third
    assert len(fetcher.calls) == 4


@pytest.mark.anyio
@pytest.mark.parametrize("body", [document(), document(client_secret="x")])
async def test_concurrent_requests_for_one_url_share_one_fetch(
    server: AuthorizationServer, fetcher: FakeFetcher, body: dict[str, Any]
) -> None:
    fetcher.serve(body)
    fetcher.gate = anyio.Event()
    outcomes: list[str] = []

    async def ask() -> None:
        try:
            await server.describe_client(URL)
        except OAuthError as exc:
            outcomes.append(exc.error)
        else:
            outcomes.append("ok")

    with anyio.fail_after(5):
        async with anyio.create_task_group() as group:
            for _ in range(20):
                group.start_soon(ask)
            await anyio.wait_all_tasks_blocked()
            fetcher.gate.set()
    assert len(outcomes) == 20 and len(set(outcomes)) == 1
    assert fetcher.calls == [URL]


@pytest.mark.anyio
async def test_only_so_many_fetches_run_at_once(
    server: AuthorizationServer, fetcher: FakeFetcher
) -> None:
    urls = [f"https://client.example/{n}.json" for n in range(11)]
    for url in urls:
        fetcher.serve(document(url), url)
    fetcher.gate = anyio.Event()
    with anyio.fail_after(5):
        async with anyio.create_task_group() as group:
            for url in urls[:10]:
                group.start_soon(server.describe_client, url)
            await anyio.wait_all_tasks_blocked()
            try:
                error = await refused(server, urls[10])
            finally:
                fetcher.gate.set()
            assert (error.error, error.status) == ("temporarily_unavailable", 503)
    assert urls[10] not in fetcher.calls
    await server.describe_client(urls[10])  # not remembered as a failure


@pytest.mark.anyio
async def test_a_busy_server_keeps_the_documents_it_has(
    server: AuthorizationServer, fetcher: FakeFetcher, clock: Clock
) -> None:
    await server.describe_client(URL)
    clock.advance(timedelta(minutes=6))  # past the cache time, inside the maximum
    slow = [f"https://slow.example/{n}.json" for n in range(10)]
    for url in slow:
        fetcher.serve(document(url), url)
    fetcher.gate = anyio.Event()
    with anyio.fail_after(5):
        async with anyio.create_task_group() as group:
            for url in slow:
                group.start_soon(server.describe_client, url)
            await anyio.wait_all_tasks_blocked()
            try:
                assert (await server.describe_client(URL)).client_id == URL
            finally:
                fetcher.gate.set()
    assert fetcher.calls.count(URL) == 1
    await server.describe_client(URL)  # the slots are free again: now it is fetched
    assert fetcher.calls.count(URL) == 2


@pytest.mark.anyio
async def test_refused_urls_do_not_push_out_valid_documents(
    cimd_config: OAuthConfig, clock: Clock, fetcher: FakeFetcher
) -> None:
    server = AuthorizationServer(
        config=replace(cimd_config, cimd_cache_size=4),
        stores=in_memory_stores(),
        now=clock,
        metadata_fetcher=fetcher,
    )
    await server.describe_client(URL)
    for n in range(20):
        bad = f"https://bad.example/{n}.json"
        fetcher.serve(MetadataFetchError("refused"), bad)
        assert (await refused(server, bad)).error == "invalid_client"
    await server.describe_client(URL)
    assert fetcher.calls.count(URL) == 1


@pytest.mark.anyio
async def test_a_document_in_use_is_the_last_to_leave(
    cimd_config: OAuthConfig, clock: Clock, fetcher: FakeFetcher
) -> None:
    server = AuthorizationServer(
        config=replace(cimd_config, cimd_cache_size=2),
        stores=in_memory_stores(),
        now=clock,
        metadata_fetcher=fetcher,
    )
    urls = [f"https://client.example/{n}.json" for n in range(3)]
    for url in urls:
        fetcher.serve(document(url), url)
    await server.describe_client(urls[0])
    await server.describe_client(urls[1])
    await server.describe_client(urls[0])  # read again: now urls[1] is the oldest
    await server.describe_client(urls[2])
    await server.describe_client(urls[0])
    assert fetcher.calls.count(urls[0]) == 1


@pytest.mark.anyio
async def test_a_hostile_document_is_never_an_unhandled_error(
    server: AuthorizationServer, fetcher: FakeFetcher, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The safety net: a bug in the checks must be a refusal, remembered like any other.
    def explode(*_args: Any) -> None:
        raise ValueError("a bug")

    monkeypatch.setattr("litestar_oauth_server.cimd.parse_client_metadata", explode)
    for _ in range(2):
        error = await refused(server)
        assert (error.error, error.description) == ("invalid_client", INVALID)
    assert len(fetcher.calls) == 1


def test_bad_cache_values_are_refused(config: OAuthConfig) -> None:
    with pytest.raises(ValueError, match="min_ttl"):
        replace(config, cimd_min_ttl=timedelta(hours=2), cimd_max_ttl=timedelta(hours=1))
    with pytest.raises(ValueError, match="max_entries"):
        replace(config, cimd_cache_size=0)


# -- the real fetcher behind the server: the two cases the issue names ----------------------------


def real_fetcher(handler: Any, address: str) -> HttpxMetadataFetcher:
    async def resolve(_host: str, _port: int) -> Sequence[str]:
        return [address]

    return HttpxMetadataFetcher(
        resolver=resolve, transport_factory=lambda: httpx.MockTransport(handler)
    )


@pytest.mark.anyio
async def test_a_client_id_on_a_private_address_is_refused(cimd_config: OAuthConfig) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=document())

    server = AuthorizationServer(
        config=cimd_config,
        stores=in_memory_stores(),
        metadata_fetcher=real_fetcher(handler, "10.0.0.5"),
    )
    error = await refused(server)
    assert (error.error, error.description) == ("invalid_client", NOT_FETCHED)
    assert "10.0.0.5" not in str(error)
    assert requests == []


@pytest.mark.anyio
async def test_a_redirect_to_another_host_is_refused(cimd_config: OAuthConfig) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.headers["host"] == "client.example":
            location = "https://other.example/oauth/metadata.json"
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200, json=document())

    server = AuthorizationServer(
        config=cimd_config,
        stores=in_memory_stores(),
        metadata_fetcher=real_fetcher(handler, "93.184.216.34"),
    )
    error = await refused(server)
    assert (error.error, error.description) == ("invalid_client", NOT_FETCHED)
    assert len(requests) == 1  # other.example was never asked


# -- HTTP -----------------------------------------------------------------------------------------


def app_client(server: AuthorizationServer) -> TestClient[Any]:
    return TestClient(Litestar([], plugins=[LitestarOAuth(server)]))


def token_form(**over: str) -> dict[str, str]:
    return {"grant_type": "authorization_code", "code": "c", "code_verifier": VERIFIER, **over}


def test_the_metadata_says_it_only_when_enabled(
    config: OAuthConfig, server: AuthorizationServer
) -> None:
    with app_client(server) as http:
        body = http.get("/.well-known/oauth-authorization-server").json()
    assert body["client_id_metadata_document_supported"] is True
    assert body["authorization_response_iss_parameter_supported"] is True

    off = AuthorizationServer(config=config, stores=in_memory_stores())
    with app_client(off) as http:
        body = http.get("/.well-known/oauth-authorization-server").json()
    assert body["client_id_metadata_document_supported"] is False
    assert body["authorization_response_iss_parameter_supported"] is False


def test_the_token_endpoint_answers_with_oauth_errors(
    server: AuthorizationServer, fetcher: FakeFetcher
) -> None:
    fetcher.serve(MetadataFetchError("the host resolves to 10.1.2.3, which is not public"))
    with app_client(server) as http:
        refused_fetch = http.post("/oauth/token", data=token_form(client_id=URL))
        bad_url = http.post("/oauth/token", data=token_form(client_id=URL + "?a=1"))
    assert refused_fetch.status_code == 400
    assert refused_fetch.json() == {"error": "invalid_client", "error_description": NOT_FETCHED}
    assert "10.1.2.3" not in refused_fetch.text
    assert bad_url.json() == {"error": "invalid_client", "error_description": BAD_URL}


def test_the_token_endpoint_answers_503_for_a_failure_that_may_pass(
    server: AuthorizationServer, fetcher: FakeFetcher
) -> None:
    fetcher.serve(MetadataFetchError("timeout", transient=True))
    with app_client(server) as http:
        response = http.post("/oauth/token", data=token_form(client_id=URL))
    assert response.status_code == 503
    assert response.json()["error"] == "temporarily_unavailable"


@pytest.mark.parametrize(
    ("extra_form", "headers"),
    [
        ({"client_secret": "s"}, {}),
        ({"client_assertion": "a.b.c"}, {}),
        ({}, {"authorization": "Basic dXNlcjpwYXNz"}),
    ],
)
def test_the_token_endpoint_refuses_authentication_from_a_document_client(
    server: AuthorizationServer, extra_form: dict[str, str], headers: dict[str, str]
) -> None:
    with app_client(server) as http:
        response = http.post(
            "/oauth/token", data=token_form(client_id=URL, **extra_form), headers=headers
        )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"
    assert "public" in response.json()["error_description"]


# -- httpx is optional ----------------------------------------------------------------------------


def run_without_httpx(code: str) -> subprocess.CompletedProcess[str]:
    script = 'import sys\nsys.modules["httpx"] = None\n' + textwrap.dedent(code)
    return subprocess.run(  # noqa: S603 (a fixed script and our own interpreter)
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, check=False
    )


CONFIG = """
    from litestar_oauth_server import AuthorizationServer, OAuthConfig, in_memory_stores
    config = OAuthConfig(
        issuer="https://api.example.com",
        authorization_endpoint="https://app.example.com/oauth/authorize",
        resources=("https://api.example.com/mcp",),
        scopes_supported=("things:read",),
        cimd_enabled={enabled},
    )
"""


def test_the_base_package_works_without_httpx() -> None:
    result = run_without_httpx(
        CONFIG.format(enabled=False)
        + """
    AuthorizationServer(config=config, stores=in_memory_stores())
    import litestar_oauth_server.plugin
    """
    )
    assert result.returncode == 0, result.stderr


def test_enabling_it_without_httpx_says_what_to_install() -> None:
    result = run_without_httpx(
        CONFIG.format(enabled=True)
        + """
    try:
        AuthorizationServer(config=config, stores=in_memory_stores())
    except ImportError as exc:
        print(exc)
    """
    )
    assert result.returncode == 0, result.stderr
    assert 'pip install "litestar-oauth-server[cimd]"' in result.stdout


def test_a_fetcher_of_your_own_needs_no_httpx() -> None:
    result = run_without_httpx(
        CONFIG.format(enabled=True)
        + """
    async def fetch(url):
        raise NotImplementedError
    server = AuthorizationServer(config=config, stores=in_memory_stores(), metadata_fetcher=fetch)
    print(server.cimd_enabled)
    """
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "True"
