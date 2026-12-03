"""Client ID Metadata Documents: a ``client_id`` that is an https URL (#8).

The client publishes a JSON document at the URL. The server fetches it, checks it, and uses the
result as a public client. Rules from draft-ietf-oauth-client-id-metadata-document-03 and the MCP
authorization spec of 2025-11-25.

This module has the rules and the cache. It makes no network call: a ``MetadataFetcher`` does.
The default one is ``litestar_oauth_server.cimd_fetch.HttpxMetadataFetcher``, which holds the
SSRF controls. It is off unless ``OAuthConfig.cimd_enabled`` is true.
"""

from __future__ import annotations

import json
import logging
import re
import unicodedata
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any, Literal, NoReturn, Protocol, cast
from urllib.parse import unquote, urlsplit

import anyio

from litestar_oauth_server.models import (
    GRANT_AUTHORIZATION_CODE,
    GRANT_DEVICE_CODE,
    OAuthClient,
    OAuthError,
)

logger = logging.getLogger("litestar_oauth_server.cimd")

MAX_URL_LENGTH = 2048
MAX_CLIENT_NAME = 255
MAX_REDIRECT_URIS = 20
DEFAULT_MAX_CONCURRENT_FETCHES = 10

# https, a DNS name or an IPv4 address, an optional port, and a path of RFC 3986 characters.
# Userinfo, a query, a fragment, a backslash, a space, an IPv6 literal and non-ASCII do not match.
_CLIENT_ID_URL = re.compile(
    r"https://(?P<host>[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
    r"(?::(?P<port>[0-9]{1,5}))?"
    r"(?P<path>/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)"
)
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_SECONDS = re.compile(r"[0-9]{1,9}")
_URI_CHARS = re.compile(r"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
_MAX_PORT = 65535
_SECRET_MEMBERS = ("client_secret", "client_secret_expires_at")
# RFC 7517 and RFC 7518: the members that hold private or symmetric key material.
_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
_INFORMATIVE_URIS = ("client_uri", "logo_uri", "policy_uri", "tos_uri")
# Control, format, surrogate, private use, and line and paragraph separators.
_UNSAFE_NAME_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})

_ERROR_NOT_A_CLIENT_ID_URL = "client_id is not a usable Client Identifier URL"
_ERROR_FETCH = "the client metadata document could not be fetched"
_ERROR_INVALID = "the client metadata document is not valid"
_ERROR_BUSY = "too many client metadata documents are being fetched; try again"


@dataclass(frozen=True, slots=True)
class FetchedMetadata:
    """What a ``MetadataFetcher`` returns: the body of a 200 response and its cache headers.

    ``cache_control`` is the value of the ``Cache-Control`` header, or empty. ``age`` is the
    ``Age`` header in seconds, or 0.
    """

    body: bytes
    cache_control: str = ""
    age: int = 0


class MetadataFetchError(Exception):
    """A ``MetadataFetcher`` could not get the document.

    ``reason`` goes to the log, never to the client. ``transient`` is true for a failure that may
    pass (a timeout, a network error, a 5xx): the server then keeps a document it already has.
    """

    def __init__(self, reason: str, *, transient: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.transient = transient


class MetadataFetcher(Protocol):
    """Fetch the document at a Client Identifier URL.

    The URL has passed ``client_id_url_problem``. Raise ``MetadataFetchError`` for every failure.
    A fetcher of your own replaces ``HttpxMetadataFetcher`` and all its SSRF controls: it must
    refuse private addresses and redirects itself, and it must end by itself (a timeout).
    """

    async def __call__(self, url: str) -> FetchedMetadata: ...


def client_id_url_problem(url: str) -> str | None:
    """Why ``url`` is not a usable Client Identifier URL, or ``None`` when it is one.

    The draft (section 3) demands https, no userinfo, no fragment, a path other than ``/`` and no
    ``.`` or ``..`` path segment. This is stricter in three points: no query (the draft says
    SHOULD NOT), no IPv6 literal, and at most ``MAX_URL_LENGTH`` characters. The URL is never
    normalized.
    """
    if len(url) > MAX_URL_LENGTH:
        return "longer than the limit"
    match = _CLIENT_ID_URL.fullmatch(url)
    if match is None:
        return "not https, or it has userinfo, a query, a fragment or a character that is refused"
    port = match["port"]
    if port is not None and not 0 < int(port) <= _MAX_PORT:
        return "the port is out of range"
    return _path_problem(match["path"])


def _path_problem(path: str) -> str | None:
    if path == "/":
        return "the path is /"
    if _BAD_PERCENT.search(path):
        return "a percent sign is not followed by two hex digits"
    # Also after decoding the whole path: %2f must not hide a segment from this check.
    segments = (*path.split("/"), *unquote(path).replace("\\", "/").split("/"))
    if any(unquote(segment) in {".", ".."} for segment in segments):
        return "the path has a . or .. segment"
    return None


def cache_lifetime(
    fetched: FetchedMetadata, *, minimum: timedelta, maximum: timedelta
) -> timedelta:
    """How long a fetched document is used before the next fetch.

    ``max-age`` minus ``Age``, kept between ``minimum`` and ``maximum``. ``minimum`` when the
    response has no ``max-age``, or has ``no-store`` or ``no-cache``: the draft (section 6.2)
    lets a server fetch less often than the headers ask. ``Expires`` and ``s-maxage`` are not read.
    """
    max_age: int | None = None
    for raw in fetched.cache_control.split(","):
        name, _, value = raw.strip().partition("=")
        directive = name.strip().lower()
        if directive in {"no-store", "no-cache"}:
            return minimum
        if directive == "max-age" and _SECONDS.fullmatch(value.strip().strip('"')):
            max_age = int(value.strip().strip('"'))
    if max_age is None:
        return minimum
    seconds = max(max_age - max(fetched.age, 0), 0)
    return min(max(timedelta(seconds=seconds), minimum), maximum)


class _DocumentError(Exception):
    """The document was fetched and is refused. The text goes to the log only."""


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DocumentError(f"the member {key!r} appears twice")
        out[key] = value
    return out


def _refuse_constant(name: str) -> NoReturn:
    raise _DocumentError(f"{name} is not JSON")


def _load(body: bytes) -> dict[str, Any]:
    try:
        loaded = json.loads(
            body.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_refuse_constant
        )
    except (ValueError, RecursionError) as exc:
        raise _DocumentError(f"not a JSON document ({type(exc).__name__})") from None
    if not isinstance(loaded, dict):
        raise _DocumentError("the document is not a JSON object")
    return cast("dict[str, Any]", loaded)


def _strings(document: dict[str, Any], member: str, default: tuple[str, ...]) -> tuple[str, ...]:
    """An optional member that is an array of strings."""
    if member not in document:
        return default
    value = document[member]
    if not isinstance(value, list):
        raise _DocumentError(f"{member} is not an array")
    items = cast("list[Any]", value)
    if not all(isinstance(item, str) for item in items):
        raise _DocumentError(f"{member} has a member that is not a string")
    return tuple(cast("list[str]", items))


def _check_authentication(document: dict[str, Any]) -> None:
    """Refuse a secret, and every client that cannot be a public client (draft sections 4.1, 5)."""
    for member in _SECRET_MEMBERS:
        if member in document:
            raise _DocumentError(f"{member} must not be used")
    single = document.get("token_endpoint_auth_method")
    if "token_endpoint_auth_method" in document and not isinstance(single, str):
        raise _DocumentError("token_endpoint_auth_method is not a string")
    listed = _strings(document, "token_endpoint_auth_methods_supported", ())
    if "token_endpoint_auth_methods_supported" in document and not listed:
        raise _DocumentError("token_endpoint_auth_methods_supported is empty")
    methods = listed or ((single,) if isinstance(single, str) else ("none",))
    declared = (*listed, *((single,) if isinstance(single, str) else ()))
    if any(method.startswith("client_secret") for method in declared):
        raise _DocumentError("a token endpoint auth method uses a shared secret")
    if listed and isinstance(single, str) and single not in listed:
        raise _DocumentError(
            "token_endpoint_auth_method is not in token_endpoint_auth_methods_supported"
        )
    if "none" not in methods:
        raise _DocumentError("the client does not offer the auth method none")
    _check_keys(document)


def _check_keys(document: dict[str, Any]) -> None:
    """``jwks`` and ``jwks_uri`` are never used here; refuse the forms the draft forbids."""
    if "jwks" in document and "jwks_uri" in document:
        raise _DocumentError("jwks and jwks_uri are both present")
    if "jwks_uri" in document and not isinstance(document["jwks_uri"], str):
        raise _DocumentError("jwks_uri is not a string")
    if "jwks" not in document:
        return
    jwks = document["jwks"]
    keys = cast("dict[str, Any]", jwks).get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        raise _DocumentError("jwks has no keys array")
    for key in cast("list[Any]", keys):
        if not isinstance(key, dict):
            raise _DocumentError("jwks has a key that is not an object")
        if _PRIVATE_JWK_MEMBERS & set(cast("dict[str, Any]", key)):
            raise _DocumentError("jwks has private key material")


def _client_name(document: dict[str, Any]) -> str:
    name = document.get("client_name")
    if not isinstance(name, str) or not name.strip():
        raise _DocumentError("client_name is missing or not a string")
    if len(name) > MAX_CLIENT_NAME:
        raise _DocumentError("client_name is longer than the limit")
    if any(unicodedata.category(char) in _UNSAFE_NAME_CATEGORIES for char in name):
        raise _DocumentError("client_name has a control, format or surrogate character")
    return name


def _informative_uri(document: dict[str, Any], member: str) -> str:
    """An optional https URL that the consent page may show. Never fetched here."""
    if member not in document:
        return ""
    value = document[member]
    if not isinstance(value, str):
        raise _DocumentError(f"{member} is not a string")
    if len(value) > MAX_URL_LENGTH or _URI_CHARS.fullmatch(value) is None:
        raise _DocumentError(f"{member} is too long or has a character that is refused")
    try:
        parts = urlsplit(value)
        usable = parts.scheme == "https" and bool(parts.hostname)
    except ValueError:
        usable = False
    if not usable:
        raise _DocumentError(f"{member} is not an https URL")
    return value


def _redirect_uri_usable(uri: str, rules: DocumentRules) -> bool:
    """The server's own rule, and two more for a URI that a stranger wrote.

    Only URI characters (no space, no line break, no non-ASCII), and no userinfo.
    """
    if len(uri) > MAX_URL_LENGTH or _URI_CHARS.fullmatch(uri) is None:
        return False
    try:
        has_userinfo = urlsplit(uri).username is not None
        return not has_userinfo and rules.redirect_uri_allowed(uri)
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class DocumentRules:
    """What the server accepts in a document: its grant types and its redirect URI rule."""

    supported_grants: frozenset[str]
    redirect_uri_allowed: Callable[[str], bool]


def parse_client_metadata(
    body: bytes, url: str, rules: DocumentRules, now: datetime
) -> OAuthClient:
    """The public client a metadata document describes. Raises when the document is refused.

    Checked: ``client_id`` equals ``url`` character by character; no ``client_secret``; the client
    offers the auth method ``none`` and no shared-secret method; ``client_name`` is present;
    every redirect URI passes the server's rule; ``grant_types`` and ``response_types`` each
    share a value with what the server supports. Members this library does not know are ignored.
    """
    document = _load(body)
    if document.get("client_id") != url:
        raise _DocumentError("client_id is not equal to the URL of the document")
    _check_authentication(document)
    declared_grants = _strings(document, "grant_types", (GRANT_AUTHORIZATION_CODE,))
    grants = tuple(g for g in dict.fromkeys(declared_grants) if g in rules.supported_grants)
    if GRANT_AUTHORIZATION_CODE not in grants and GRANT_DEVICE_CODE not in grants:
        raise _DocumentError("grant_types has no grant that starts a login here")
    if "code" not in _strings(document, "response_types", ("code",)):
        raise _DocumentError("response_types does not have code")
    redirect_uris = _strings(document, "redirect_uris", ())
    if GRANT_AUTHORIZATION_CODE in grants and not redirect_uris:
        raise _DocumentError("redirect_uris is missing or empty")
    if len(redirect_uris) > MAX_REDIRECT_URIS:
        raise _DocumentError("redirect_uris has more entries than the limit")
    if not all(_redirect_uri_usable(uri, rules) for uri in redirect_uris):
        raise _DocumentError("a redirect URI is not https or loopback http, or has userinfo")
    return OAuthClient(
        client_id=url,
        client_name=_client_name(document),
        redirect_uris=redirect_uris,
        created_at=now,
        grant_types=grants,
        client_uri=_informative_uri(document, "client_uri"),
        logo_uri=_informative_uri(document, "logo_uri"),
        policy_uri=_informative_uri(document, "policy_uri"),
        tos_uri=_informative_uri(document, "tos_uri"),
        metadata_document=True,
    )


@dataclass(frozen=True, slots=True)
class CachePolicy:
    """The limits of the document cache. ``OAuthConfig`` has the same values as ``cimd_*``."""

    min_ttl: timedelta = timedelta(minutes=5)
    max_ttl: timedelta = timedelta(hours=24)
    failure_ttl: timedelta = timedelta(seconds=60)
    max_entries: int = 1024
    max_concurrent_fetches: int = DEFAULT_MAX_CONCURRENT_FETCHES

    def __post_init__(self) -> None:
        if not timedelta(0) < self.min_ttl <= self.max_ttl:
            raise ValueError("the cache needs 0 < min_ttl <= max_ttl")
        if self.failure_ttl <= timedelta(0):
            raise ValueError("failure_ttl must be positive")
        if self.max_entries < 1 or self.max_concurrent_fetches < 1:
            raise ValueError("max_entries and max_concurrent_fetches must be at least 1")


@dataclass(frozen=True, slots=True)
class OwnIdentifiers:
    """The server's own names, which no client may use (draft section 10.1).

    ``urls`` are the issuer and the resources. ``hosts`` are the hosts of the issuer, the
    authorization endpoint and the resources: a document on one of them is never fetched, so a
    request cannot make the server call itself. ``allowed_hosts``, when not empty, is the only
    list of hosts a document may come from.
    """

    urls: frozenset[str] = frozenset()
    hosts: frozenset[str] = frozenset()
    allowed_hosts: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class _Entry:
    """What the cache knows about one URL.

    ``client`` is the last valid document, or ``None``. ``failed`` says how the last fetch ended:
    ``""`` (it worked), ``"transient"`` (may pass), ``"fetch"`` (refused fetch) or ``"invalid"``
    (refused document). No fetch runs before ``recheck_at``. After a transient failure ``client``
    is still served until ``usable_until``.
    """

    client: OAuthClient | None
    failed: Literal["", "transient", "fetch", "invalid"]
    recheck_at: datetime
    usable_until: datetime


def _unavailable() -> OAuthError:
    return OAuthError("temporarily_unavailable", _ERROR_FETCH, 503)


class ClientMetadataResolver:
    """Turn a Client Identifier URL into an ``OAuthClient``, with a bounded cache in memory.

    One instance belongs to one ``AuthorizationServer``, which builds it. The cache is per
    process. Requests for one URL share one fetch. A failed fetch is not repeated for
    ``failure_ttl``. Every refusal is an ``OAuthError`` with a fixed text: the reason, the resolved
    address and the exception text go to the log ``litestar_oauth_server.cimd`` only.
    """

    def __init__(
        self,
        *,
        fetcher: MetadataFetcher,
        now: Callable[[], datetime],
        rules: DocumentRules,
        own: OwnIdentifiers,
        policy: CachePolicy,
    ) -> None:
        self._fetcher = fetcher
        self._now = now
        self._rules = rules
        self._own = own
        self._policy = policy
        # Valid documents and failures are kept apart: a flood of refused URLs costs no fetch,
        # and it must not push valid documents out.
        self._cache: OrderedDict[str, _Entry] = OrderedDict()
        self._failures: OrderedDict[str, _Entry] = OrderedDict()
        self._locks: dict[str, tuple[anyio.Lock, int]] = {}
        self._fetching = 0

    def peek(self, url: str) -> OAuthClient | None:
        """The last valid document of ``url`` in the cache, also when it is old. Never fetches."""
        entry = self._cache.get(url)
        return entry.client if entry is not None else None

    def _entry(self, url: str) -> _Entry | None:
        entry = self._cache.get(url)
        if entry is not None:
            self._cache.move_to_end(url)  # a document in use is the last to leave
            return entry
        return self._failures.get(url)

    async def resolve(self, url: str) -> OAuthClient:
        """The client of ``url``. Raises ``OAuthError`` when there is none.

        ``invalid_client`` (400) for a refused URL, a refused fetch or a refused document.
        ``temporarily_unavailable`` (503) for a failure that may pass, when no earlier valid
        document is left to use.
        """
        self._check_url(url)
        entry = self._entry(url)
        if entry is None or self._now() >= entry.recheck_at:
            entry = await self._refresh_once(url)
        return self._answer(entry)

    def _check_url(self, url: str) -> None:
        problem = client_id_url_problem(url)
        host = (urlsplit(url).hostname or "").lower() if problem is None else ""
        if problem is None and url in self._own.urls:
            problem = "it is the issuer or a resource of this server"
        if problem is None and host in self._own.hosts:
            problem = "its host is a host of this server"
        if problem is None and self._own.allowed_hosts and host not in self._own.allowed_hosts:
            problem = "its host is not in cimd_allowed_hosts"
        if problem is not None:
            logger.info("refused the client_id %r: %s", url[:MAX_URL_LENGTH], problem)
            raise OAuthError("invalid_client", _ERROR_NOT_A_CLIENT_ID_URL)

    def _answer(self, entry: _Entry) -> OAuthClient:
        if not entry.failed and entry.client is not None:
            return entry.client
        if entry.failed == "transient":
            if entry.client is not None and self._now() < entry.usable_until:
                return entry.client
            raise _unavailable()
        raise OAuthError(
            "invalid_client", _ERROR_FETCH if entry.failed == "fetch" else _ERROR_INVALID
        )

    async def _refresh_once(self, url: str) -> _Entry:
        """Fetch under a lock per URL, so waiting requests read what the first one stored."""
        lock, users = self._locks.get(url) or (anyio.Lock(), 0)
        self._locks[url] = (lock, users + 1)
        try:
            async with lock:
                entry = self._entry(url)
                now = self._now()
                if entry is not None and now < entry.recheck_at:
                    return entry
                if self._fetching >= self._policy.max_concurrent_fetches:
                    if entry is not None and entry.client is not None and now < entry.usable_until:
                        # Busy is like a network failure: keep the document we have. Not stored,
                        # so the next request tries again.
                        return replace(entry, failed="transient")
                    logger.info("too many fetches run; refused %r for now", url)
                    raise OAuthError("temporarily_unavailable", _ERROR_BUSY, 503)
                self._fetching += 1
                try:
                    entry = await self._refresh(url, entry)
                finally:
                    self._fetching -= 1
                self._store(url, entry)
                return entry
        finally:
            lock, users = self._locks[url]
            if users <= 1:
                del self._locks[url]
            else:
                self._locks[url] = (lock, users - 1)

    async def _refresh(self, url: str, old: _Entry | None) -> _Entry:
        now = self._now()
        retry_at = now + self._policy.failure_ttl
        try:
            fetched = await self._fetcher(url)
        except MetadataFetchError as exc:
            logger.info("could not fetch %r: %s", url, exc.reason)
            if exc.transient:
                return self._transient(old, retry_at)
            return _Entry(client=None, failed="fetch", recheck_at=retry_at, usable_until=now)
        except Exception as exc:  # noqa: BLE001 (a fetcher of the host; its text must not leak)
            logger.warning("the metadata fetcher raised %s for %r", type(exc).__name__, url)
            return self._transient(old, retry_at)
        try:
            client = parse_client_metadata(fetched.body, url, self._rules, now)
        except _DocumentError as exc:
            logger.info("refused the document at %r: %s", url, exc)
            return _Entry(client=None, failed="invalid", recheck_at=retry_at, usable_until=now)
        except Exception as exc:  # noqa: BLE001 (a hostile document must never be a 500)
            logger.warning("the document at %r raised %s", url, type(exc).__name__)
            return _Entry(client=None, failed="invalid", recheck_at=retry_at, usable_until=now)
        if old is not None and old.client is not None:
            client = replace(client, created_at=old.client.created_at)
        lifetime = cache_lifetime(
            fetched, minimum=self._policy.min_ttl, maximum=self._policy.max_ttl
        )
        return _Entry(
            client=client,
            failed="",
            recheck_at=now + lifetime,
            usable_until=now + self._policy.max_ttl,
        )

    def _transient(self, old: _Entry | None, retry_at: datetime) -> _Entry:
        """Keep the document we had: a network error does not end a client (draft section 6.1)."""
        client = old.client if old is not None else None
        usable_until = old.usable_until if old is not None else retry_at
        return _Entry(
            client=client, failed="transient", recheck_at=retry_at, usable_until=usable_until
        )

    def _store(self, url: str, entry: _Entry) -> None:
        keep, drop = (
            (self._cache, self._failures)
            if entry.client is not None
            else (self._failures, self._cache)
        )
        drop.pop(url, None)
        keep[url] = entry
        keep.move_to_end(url)
        while len(keep) > self._policy.max_entries:
            keep.popitem(last=False)
