"""The default metadata fetcher refuses every unsafe fetch (#8).

No test here opens a socket: the resolver is a fake and the transport is ``httpx.MockTransport``.
"""

import ipaddress
import json
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence

import anyio
import httpx
import pytest

from litestar_oauth_server import MetadataFetchError
from litestar_oauth_server.cimd_fetch import HttpxMetadataFetcher, is_public_address

URL = "https://client.example/oauth/metadata.json"
PUBLIC = "93.184.216.34"
BODY = json.dumps({"client_id": URL}).encode()
JSON = {"content-type": "application/json"}

type Handler = Callable[[httpx.Request], httpx.Response | Awaitable[httpx.Response]]


def answer(body: bytes = BODY, headers: dict[str, str] | None = None) -> httpx.Response:
    """A 200 answer whose body is still unread, as a real transport gives it."""
    declared = {"content-length": str(len(body)), **(JSON if headers is None else headers)}
    return httpx.Response(200, headers=declared, stream=httpx.ByteStream(body))


def default_handler(_request: httpx.Request) -> httpx.Response:
    return answer()


class Network:
    """A fake resolver and a fake transport that record what the fetcher asked for."""

    def __init__(self, handler: Handler | None = None, *addresses: str) -> None:
        self.handler: Handler = handler or default_handler
        self.addresses: Sequence[str] = addresses or (PUBLIC,)
        self.resolved: list[tuple[str, int]] = []
        self.requests: list[httpx.Request] = []

    async def resolve(self, host: str, port: int) -> Sequence[str]:
        self.resolved.append((host, port))
        return self.addresses

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.handler(request)
        return answer if isinstance(answer, httpx.Response) else await answer

    def fetcher(
        self, *, timeout: float = 5.0, max_bytes: int = 5120, ports: frozenset[int] | None = None
    ) -> HttpxMetadataFetcher:
        return HttpxMetadataFetcher(
            resolver=self.resolve,
            transport_factory=lambda: httpx.MockTransport(self.handle),
            timeout=timeout,
            max_bytes=max_bytes,
            allowed_ports=ports or frozenset({443}),
        )


async def refusal(network: Network, url: str = URL, **over: float) -> MetadataFetchError:
    with pytest.raises(MetadataFetchError) as excinfo:
        await network.fetcher(**over)(url)  # type: ignore[arg-type]
    return excinfo.value


@pytest.mark.anyio
async def test_a_public_document_is_fetched_with_its_cache_headers() -> None:
    headers = {**JSON, "cache-control": "max-age=600", "age": "30"}
    network = Network(lambda _request: answer(headers=headers))
    fetched = await network.fetcher()(URL)
    assert fetched.body == BODY
    assert fetched.cache_control == "max-age=600"
    assert fetched.age == 30


@pytest.mark.anyio
async def test_the_connection_goes_to_the_checked_address_and_keeps_the_host_name() -> None:
    # DNS rebinding: the name is resolved once, and the request goes to that address.
    network = Network()
    await network.fetcher()(URL)
    assert network.resolved == [("client.example", 443)]
    (request,) = network.requests
    assert request.url.host == PUBLIC
    assert str(request.url) == f"https://{PUBLIC}/oauth/metadata.json"
    assert request.headers["host"] == "client.example"
    assert request.extensions["sni_hostname"] == "client.example"


@pytest.mark.anyio
async def test_an_ipv6_address_is_pinned_in_brackets() -> None:
    network = Network(None, "2606:2800:220:1:248:1893:25c8:1946")
    await network.fetcher()(URL)
    assert network.requests[0].url.host == "2606:2800:220:1:248:1893:25c8:1946"
    assert network.requests[0].headers["host"] == "client.example"


NOT_PUBLIC = [
    "10.0.0.1",  # private
    "172.16.5.4",  # private
    "192.168.1.1",  # private
    "127.0.0.1",  # loopback
    "169.254.169.254",  # link-local, the cloud metadata address
    "224.0.0.1",  # multicast
    "240.0.0.1",  # reserved
    "0.0.0.0",  # noqa: S104 (unspecified, as a value to refuse)
    "100.64.0.1",  # shared address space (RFC 6598)
    "192.0.2.1",  # documentation
    "::1",  # loopback
    "::",  # unspecified
    "fe80::1",  # link-local
    "fc00::1",  # unique-local
    "fd12:3456:789a::1",  # unique-local
    "fec0::1",  # site-local
    "ff02::1",  # multicast
    "2001:db8::1",  # documentation
    "::ffff:10.0.0.1",  # IPv4-mapped private
    "::ffff:8.8.8.8",  # IPv4-mapped public: refused too
    "64:ff9b::a00:1",  # NAT64 of 10.0.0.1
    "2002:a00:1::1",  # 6to4 of 10.0.0.1
    "2001:0:a00:1::1",  # Teredo
    "2606:4700::5efe:7f00:1",  # ISATAP of 127.0.0.1 in a global prefix
    "192.0.0.9",  # IETF protocol assignments
    "192.31.196.1",  # AS112
    "192.52.193.1",  # AMT
    "192.88.99.1",  # the old 6to4 relay
    "192.175.48.1",  # AS112
    "2001:1::1",  # IETF protocol assignments
    "2001:20::1",  # ORCHIDv2
    "2620:4f:8000::1",  # AS112
]


@pytest.mark.parametrize("address", NOT_PUBLIC)
def test_special_addresses_are_not_public(address: str) -> None:
    assert not is_public_address(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", ["93.184.216.34", "8.8.8.8", "2606:4700:4700::1111"])
def test_global_addresses_are_public(address: str) -> None:
    assert is_public_address(ipaddress.ip_address(address))


@pytest.mark.anyio
@pytest.mark.parametrize("address", NOT_PUBLIC)
async def test_a_host_that_resolves_to_a_special_address_is_refused(address: str) -> None:
    network = Network(None, address)
    error = await refusal(network)
    assert not error.transient
    assert network.requests == []  # refused before any connection


@pytest.mark.anyio
async def test_one_private_address_among_public_ones_refuses_the_host() -> None:
    network = Network(None, PUBLIC, "10.0.0.1")
    await refusal(network)
    assert network.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize("host", ["10.0.0.1", "127.0.0.1", "169.254.169.254"])
async def test_an_ip_literal_that_is_not_public_is_refused(host: str) -> None:
    network = Network()
    await refusal(network, f"https://{host}/metadata.json")
    assert network.resolved == []
    assert network.requests == []


@pytest.mark.anyio
async def test_a_number_host_is_judged_by_what_it_resolves_to() -> None:
    # getaddrinfo reads 2130706433 as 127.0.0.1; the check is on the resolved address.
    # The number is not read as an address here: it goes to the resolver, like a name.
    network = Network(None, "127.0.0.1")
    await refusal(network, "https://2130706433/metadata.json")
    assert network.resolved == [("2130706433", 443)]
    assert network.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "url",
    [
        "http://client.example/metadata.json",  # not https
        "https://user:secret@client.example/metadata.json",  # credentials
        "https://user@client.example/metadata.json",
        "https://client.example/metadata.json?x=1",
        "https://client.example/metadata.json#frag",
        "https://client.example/a/../metadata.json",
        "https://[::1]/metadata.json",
        "ftp://client.example/metadata.json",
        "file:///etc/passwd",
    ],
)
async def test_a_url_outside_the_rules_is_refused_before_any_lookup(url: str) -> None:
    network = Network()
    error = await refusal(network, url)
    assert not error.transient
    assert network.resolved == []
    assert network.requests == []


@pytest.mark.anyio
async def test_only_port_443_by_default() -> None:
    network = Network()
    url = "https://client.example:8443/metadata.json"
    await refusal(network, url)
    assert network.resolved == []

    fetched = await network.fetcher(ports=frozenset({443, 8443}))(url)
    assert fetched.body == BODY
    assert network.requests[0].url.port == 8443
    assert network.requests[0].headers["host"] == "client.example:8443"


@pytest.mark.anyio
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "location", ["https://other.example/metadata.json", "https://client.example/moved.json"]
)
async def test_a_redirect_is_refused_and_never_followed(status: int, location: str) -> None:
    network = Network(lambda _request: httpx.Response(status, headers={"location": location}))
    error = await refusal(network)
    assert not error.transient
    assert len(network.requests) == 1  # the Location was not requested


@pytest.mark.anyio
async def test_a_redirect_to_a_private_address_is_not_followed() -> None:
    network = Network(
        lambda _request: httpx.Response(302, headers={"location": "https://169.254.169.254/"})
    )
    await refusal(network)
    assert [request.url.host for request in network.requests] == [PUBLIC]


@pytest.mark.anyio
@pytest.mark.parametrize(("status", "transient"), [(404, False), (403, False), (204, False)])
async def test_a_status_other_than_200_is_refused(status: int, *, transient: bool) -> None:
    network = Network(lambda _request: httpx.Response(status, headers=JSON, content=BODY))
    assert (await refusal(network)).transient is transient


@pytest.mark.anyio
@pytest.mark.parametrize("status", [500, 502, 503, 429])
async def test_a_server_error_is_a_failure_that_may_pass(status: int) -> None:
    network = Network(lambda _request: httpx.Response(status))
    assert (await refusal(network)).transient


@pytest.mark.anyio
async def test_a_slow_server_hits_the_total_timeout() -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await anyio.sleep(30)
        return answer()

    with anyio.fail_after(5):  # the test itself must not hang
        error = await refusal(Network(slow), timeout=0.05)
    assert error.transient


@pytest.mark.anyio
async def test_a_slow_resolver_hits_the_same_timeout() -> None:
    network = Network()

    async def slow(_host: str, _port: int) -> Sequence[str]:
        await anyio.sleep(30)
        return [PUBLIC]

    fetcher = HttpxMetadataFetcher(
        resolver=slow, transport_factory=lambda: httpx.MockTransport(network.handle), timeout=0.05
    )
    with anyio.fail_after(5), pytest.raises(MetadataFetchError) as excinfo:
        await fetcher(URL)
    assert excinfo.value.transient
    assert network.requests == []


@pytest.mark.anyio
async def test_a_body_that_drips_slowly_hits_the_timeout() -> None:
    async def drip() -> AsyncIterator[bytes]:
        while True:
            yield b" "
            await anyio.sleep(0.02)

    network = Network(lambda _request: httpx.Response(200, headers=JSON, content=drip()))
    with anyio.fail_after(5):
        error = await refusal(network, timeout=0.1, max_bytes=10**6)
    assert error.transient


@pytest.mark.anyio
async def test_a_body_at_the_limit_passes_and_one_byte_more_is_refused() -> None:
    def sized(size: int) -> Network:
        return Network(lambda _request: answer(b"x" * size))

    assert len((await sized(5120).fetcher()(URL)).body) == 5120
    error = await refusal(sized(5121))
    assert not error.transient


@pytest.mark.anyio
async def test_the_limit_counts_the_bytes_read_when_no_length_is_declared() -> None:
    def chunked(size: int) -> Network:
        async def body() -> AsyncIterator[bytes]:
            yield b"x" * size

        return Network(lambda _request: httpx.Response(200, headers=JSON, content=body()))

    assert len((await chunked(5120).fetcher()(URL)).body) == 5120
    assert not (await refusal(chunked(5121))).transient


@pytest.mark.anyio
@pytest.mark.parametrize("length", ["\u00b2", "9" * 5000, "-1", "1e3"])
async def test_a_content_length_that_is_not_a_small_number_is_refused(length: str) -> None:
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", length.encode("latin-1")),
    ]
    response = httpx.Response(200, headers=headers, stream=httpx.ByteStream(BODY))
    assert not (await refusal(Network(lambda _request: response))).transient


@pytest.mark.anyio
@pytest.mark.parametrize("age", ["\u00b2", "9" * 5000, "soon"])
async def test_an_age_that_is_not_a_small_number_counts_as_zero(age: str) -> None:
    headers = [(b"content-type", b"application/json"), (b"age", age.encode("latin-1"))]
    response = httpx.Response(200, headers=headers, stream=httpx.ByteStream(BODY))
    assert (await Network(lambda _request: response).fetcher()(URL)).age == 0


@pytest.mark.anyio
async def test_a_stream_without_a_length_is_cut_at_the_limit() -> None:
    sent = 0

    async def endless() -> AsyncIterator[bytes]:
        nonlocal sent
        while True:
            sent += 1
            yield b"x" * 1024

    network = Network(lambda _request: httpx.Response(200, headers=JSON, content=endless()))
    error = await refusal(network)
    assert not error.transient
    assert sent <= 7  # stopped reading just past 5 KB


@pytest.mark.anyio
@pytest.mark.parametrize(
    "content_type", ["text/html", "text/plain", "application/octet-stream", "application/xml", ""]
)
async def test_a_content_type_that_is_not_json_is_refused(content_type: str) -> None:
    headers = {"content-type": content_type} if content_type else {}
    network = Network(lambda _request: answer(headers=headers))
    assert not (await refusal(network)).transient


@pytest.mark.anyio
@pytest.mark.parametrize(
    "content_type",
    ["application/json", "application/json; charset=utf-8", "Application/CIMD+JSON"],
)
async def test_json_content_types_pass(content_type: str) -> None:
    headers = {"content-type": content_type}
    network = Network(lambda _request: answer(headers=headers))
    assert (await network.fetcher()(URL)).body == BODY


@pytest.mark.anyio
async def test_a_compressed_body_is_refused() -> None:
    headers = {**JSON, "content-encoding": "gzip"}
    network = Network(lambda _request: answer(b"\x1f\x8b", headers))
    assert not (await refusal(network)).transient
    assert network.requests[0].headers["accept-encoding"] == "identity"


@pytest.mark.anyio
async def test_no_cookie_and_no_credential_is_sent() -> None:
    headers = {**JSON, "set-cookie": "session=abc; Path=/"}
    network = Network(lambda _request: answer(headers=headers))
    fetcher = network.fetcher()
    await fetcher(URL)
    await fetcher(URL)  # the cookie of the first answer must not come back
    for request in network.requests:
        assert set(request.headers) == {"host", "accept", "accept-encoding", "user-agent"}
        assert request.headers["accept"] == "application/json"
        assert request.content == b""


@pytest.mark.anyio
async def test_a_name_that_does_not_resolve_is_a_failure_that_may_pass() -> None:
    async def fails(_host: str, _port: int) -> Sequence[str]:
        raise OSError("Name or service not known")

    async def empty(_host: str, _port: int) -> Sequence[str]:
        return []

    for resolver in (fails, empty):
        with pytest.raises(MetadataFetchError) as excinfo:
            await HttpxMetadataFetcher(resolver=resolver)(URL)
        assert excinfo.value.transient


@pytest.mark.anyio
async def test_a_network_error_is_a_failure_that_may_pass() -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    assert (await refusal(Network(broken))).transient
