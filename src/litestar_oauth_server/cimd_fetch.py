"""The default ``MetadataFetcher``: one https GET with the SSRF controls (#8).

Needs httpx: ``pip install "litestar-oauth-server[cimd]"``. The base package does not import
this module.

What ``HttpxMetadataFetcher`` does, in order:

1. Checks the URL again (``client_id_url_problem``) and refuses a port outside ``allowed_ports``.
2. Resolves the host and refuses when any address is not public (``is_public_address``).
3. Connects to the first resolved address, not to the name, so a second DNS answer cannot move
   the connection. TLS still verifies the certificate for the host name (``sni_hostname``).
4. Sends one GET with no cookie, no credential and no proxy from the environment.
5. Refuses every status but 200. A redirect is never followed.
6. Refuses a body that is not JSON by its content type, is compressed, or is over ``max_bytes``.

Everything runs inside one time limit (``timeout``).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import anyio
import httpx

from litestar_oauth_server.cimd import FetchedMetadata, MetadataFetchError, client_id_url_problem

type Resolver = Callable[[str, int], Awaitable[Sequence[str]]]
"""Resolve a host and a port to IP addresses as text. Tests pass a fake one."""

type TransportFactory = Callable[[], httpx.AsyncBaseTransport]
"""Make the transport of one fetch. Tests pass one that returns ``httpx.MockTransport``."""

DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_BYTES = 5 * 1024
"""The draft (section 10.11) recommends reading at most 5 kilobytes."""

_OK = 200
_REDIRECTS = range(300, 400)
_SERVER_ERRORS = range(500, 600)
_TOO_MANY_REQUESTS = 429
# Special-purpose ranges that ``ipaddress`` calls global, or did in some Python version: NAT64
# (RFC 6052, RFC 8215), 6to4 (RFC 3056), the IETF protocol assignments (2001::/23, with Teredo),
# 192.0.0.0/24, the AS112 and AMT blocks, and the old 6to4 relay.
_SPECIAL = tuple(
    ipaddress.ip_network(net)
    for net in (
        "192.0.0.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.175.48.0/24",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "2001::/23",
        "2620:4f:8000::/48",
    )
)
# ISATAP (RFC 5214): an IPv4 address in the last 32 bits, after this marker.
_ISATAP_MARKERS = (bytes.fromhex("00005efe"), bytes.fromhex("02005efe"))
_DIGITS = re.compile(r"[0-9]{1,9}")


def is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether a fetch may connect to ``address``.

    False for the special-purpose addresses of the IANA registries (RFC 6890): private, loopback,
    link-local, multicast, reserved, unspecified, shared (100.64.0.0/10), unique-local,
    site-local, and the ranges in ``_SPECIAL``. False for an IPv4-mapped IPv6 address, whatever it
    maps to, and for NAT64 (well-known prefixes), 6to4, Teredo and ISATAP addresses. A NAT64
    prefix of your own network is not known here.
    """
    if any(address.version == net.version and address in net for net in _SPECIAL):
        return False
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None or address.is_site_local:
            return False
        if address.packed[8:12] in _ISATAP_MARKERS:
            return False
    return address.is_global and not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


async def system_resolver(host: str, port: int) -> Sequence[str]:
    """Resolve with the system resolver (``getaddrinfo``)."""
    found = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(sockaddr[0]) for *_, sockaddr in found]


def _default_transport() -> httpx.AsyncBaseTransport:
    return httpx.AsyncHTTPTransport(retries=0, trust_env=False)


def _refused(reason: str) -> MetadataFetchError:
    return MetadataFetchError(reason)


def _failed(reason: str) -> MetadataFetchError:
    return MetadataFetchError(reason, transient=True)


def _is_json(content_type: str) -> bool:
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == "application/json" or (
        media_type.startswith("application/") and media_type.endswith("+json")
    )


@dataclass(frozen=True, slots=True)
class HttpxMetadataFetcher:
    """Fetch a client metadata document with httpx. See the module text for the controls.

    Args:
        resolver: How a host becomes addresses. The system resolver by default.
        transport_factory: Makes the httpx transport of one fetch. A new one for each fetch, so
            no cookie and no connection is kept.
        timeout: Seconds for the whole fetch: DNS, connect, TLS and body. The draft names no value.
        max_bytes: The most body bytes read. A longer body is refused, not cut.
        allowed_ports: The ports a URL may name. Only 443 by default, so the server cannot be used
            to probe other ports of a public host. The draft allows any port.
    """

    resolver: Resolver = system_resolver
    transport_factory: TransportFactory = _default_transport
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = DEFAULT_MAX_BYTES
    allowed_ports: frozenset[int] = field(default=frozenset({443}))

    async def __call__(self, url: str) -> FetchedMetadata:
        """The body and cache headers of ``url``. Raises ``MetadataFetchError`` otherwise."""
        problem = client_id_url_problem(url)
        if problem is not None:
            raise _refused(f"the URL is refused: {problem}")
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or 443
        if port not in self.allowed_ports:
            raise _refused(f"port {port} is not allowed")
        try:
            with anyio.fail_after(self.timeout):
                address = await self._public_address(host, port)
                return await self._get(address, port, parts.netloc, host, parts.path)
        except TimeoutError:
            raise _failed(f"no answer within {self.timeout} seconds") from None
        except httpx.HTTPError as exc:
            raise _failed(f"the request failed ({type(exc).__name__})") from None

    async def _public_address(self, host: str, port: int) -> str:
        """The address to connect to. Refuses when any resolved address is not public."""
        try:
            found: Sequence[str] = [str(ipaddress.ip_address(host))]
        except ValueError:
            try:
                found = await self.resolver(host, port)
            except OSError as exc:
                raise _failed(f"the host did not resolve ({type(exc).__name__})") from None
        if not found:
            raise _failed("the host resolved to no address")
        for text in found:
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                raise _refused("the resolver gave something that is not an address") from None
            if not is_public_address(address):
                raise _refused(f"the host resolves to {address}, which is not public")
        return found[0]

    async def _get(
        self, address: str, port: int, netloc: str, host: str, path: str
    ) -> FetchedMetadata:
        literal = f"[{address}]" if ":" in address else address
        async with httpx.AsyncClient(
            transport=self.transport_factory(),
            follow_redirects=False,
            trust_env=False,
            timeout=self.timeout,
        ) as client:
            # Every header is set here: httpx adds a compressing Accept-Encoding by default.
            request = httpx.Request(
                "GET",
                f"https://{literal}:{port}{path}",
                headers={
                    "Host": netloc,
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                    "User-Agent": "litestar-oauth-server",
                },
                extensions={"sni_hostname": host, "timeout": httpx.Timeout(self.timeout).as_dict()},
            )
            response = await client.send(request, stream=True)
            try:
                return await self._read(response)
            finally:
                await response.aclose()

    async def _read(self, response: httpx.Response) -> FetchedMetadata:
        status = response.status_code
        if status in _REDIRECTS:
            raise _refused(f"the answer is a redirect ({status})")
        if status in _SERVER_ERRORS or status == _TOO_MANY_REQUESTS:
            raise _failed(f"the answer has status {status}")
        if status != _OK:
            raise _refused(f"the answer has status {status}")
        headers = response.headers
        if not _is_json(headers.get("content-type", "")):
            raise _refused("the content type is not JSON")
        if headers.get("content-encoding", "identity").strip().lower() != "identity":
            raise _refused("the body is compressed")
        declared = headers.get("content-length", "")
        if declared and _DIGITS.fullmatch(declared) is None:
            raise _refused("the content length is not a small number")
        if declared and int(declared) > self.max_bytes:
            raise _refused("the body is longer than the limit")
        body = bytearray()
        async for chunk in response.aiter_raw():
            body += chunk
            if len(body) > self.max_bytes:
                raise _refused("the body is longer than the limit")
        age = headers.get("age", "")
        return FetchedMetadata(
            body=bytes(body),
            cache_control=headers.get("cache-control", ""),
            age=int(age) if _DIGITS.fullmatch(age) else 0,
        )
