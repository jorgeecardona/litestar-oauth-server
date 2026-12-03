# Client ID Metadata Documents

Use this to accept a client that has not registered. The client sends an https URL as its
`client_id`. The server fetches the JSON document at that URL and uses it as a public client.

It is off by default. When it is on, your server makes outbound https requests to URLs that
strangers choose. Read [Threats and controls](#threats-and-controls) and [Limits](#limits) first.

## Turn it on

1. Install the extra. It adds httpx, which the default fetcher needs.

    ```bash
    pip install "litestar-oauth-server[cimd]"
    ```

2. Set `cimd_enabled=True`.

    ```python
    from litestar_oauth_server import AuthorizationServer, OAuthConfig, in_memory_stores

    server = AuthorizationServer(
        config=OAuthConfig(
            issuer="https://api.example.com",
            authorization_endpoint="https://app.example.com/oauth/authorize",
            resources=("https://api.example.com/mcp",),
            scopes_supported=("things:read",),
            cimd_enabled=True,
        ),
        stores=in_memory_stores(),
    )
    ```

3. Change your consent page as [Your consent page](#your-consent-page) says.

Without httpx, step 2 raises `ImportError` with the install command.

The server metadata then has `client_id_metadata_document_supported: true` and
`authorization_response_iss_parameter_supported: true`. Both are `false` when it is off.

## Try it without a network

This example passes a fetcher of its own, so it runs offline and needs no extra.

```python
import asyncio
import json

from litestar_oauth_server import (
    AuthorizationServer,
    FetchedMetadata,
    OAuthConfig,
    in_memory_stores,
)

URL = "https://client.example/oauth/metadata.json"
DOCUMENT = {
    "client_id": URL,
    "client_name": "Example MCP Client",
    "client_uri": "https://client.example",
    "redirect_uris": ["http://127.0.0.1:3000/callback"],
    "token_endpoint_auth_method": "none",
}


async def fetch(url: str) -> FetchedMetadata:
    """Stands in for the network, so this example runs offline."""
    return FetchedMetadata(body=json.dumps(DOCUMENT).encode(), cache_control="max-age=3600")


server = AuthorizationServer(
    config=OAuthConfig(
        issuer="https://api.example.com",
        authorization_endpoint="https://app.example.com/oauth/authorize",
        resources=("https://api.example.com/mcp",),
        scopes_supported=("things:read",),
        cimd_enabled=True,
    ),
    stores=in_memory_stores(),
    metadata_fetcher=fetch,  # leave it out to use the real fetcher (needs the cimd extra)
)


async def main() -> None:
    client = await server.describe_client(URL)
    print(client.client_name, client.metadata_document)
    print(client.redirect_uris)


asyncio.run(main())
```

```text
Example MCP Client True
('http://127.0.0.1:3000/callback',)
```

## Your consent page

`validate_request` and `describe_client` return an `OAuthClient` for a URL `client_id`, as for a
registered client. For a document client, `client.metadata_document` is true.

- Show the host of `client.client_id` next to `client.client_name`. The name is a claim of the
  client. The host is what the server checked.
- Show the host of the redirect URI of the request. Warn when it is `localhost` or `127.0.0.1`:
  any local program can use the URL of a well-known client with a loopback redirect.
- Escape `client_name`, `client_uri`, `logo_uri`, `policy_uri` and `tos_uri`. They are text from
  the client. The library checks their form (https URL, safe characters) and never fetches them.
- Do not put `logo_uri` in an `<img>` tag. The draft (section 10.9) says to download the logo,
  check that it is an image, and serve it from your own server. The library does not do this.
- When `validate_request` raises `OAuthError`, show an error page. Do not redirect to the client.

`approve` and `deny` add `iss=<issuer>` to the redirect URL when CIMD is on (RFC 9207). The draft
(section 7) demands it.

## What is checked

The URL, before any fetch:

- It starts with `https://`. It has no userinfo, no query and no fragment.
- It has a path other than `/`, with no `.` or `..` segment (also not as `%2e`).
- It has at most 2048 characters, all from the URI character set. No IPv6 literal host.
- It is not the issuer or a resource. Its host is not the host of the issuer, of the consent page
  or of a resource.
- Its host is in `cimd_allowed_hosts`, when that list is not empty.

The document:

- `client_id` equals the URL, character by character. Nothing is normalized.
- `client_secret` and `client_secret_expires_at` are absent.
- The client offers the auth method `none`, in `token_endpoint_auth_methods_supported` or in
  `token_endpoint_auth_method`. With neither, `none` is assumed. A method that starts with
  `client_secret` refuses the document.
- `jwks` and `jwks_uri` are not both present, and `jwks` has no private key member.
- `client_name` is a string of 1 to 255 characters with no control, format, surrogate or
  private-use character.
- `redirect_uris` has 1 to 20 entries. A client with only the device grant may have none. Each
  passes the same rule as a registered client: https, or http on loopback, and no fragment. Here
  it also has only URI characters (no space, no line break) and no userinfo.
- `grant_types` shares a grant with the server (default `authorization_code`), and
  `response_types` has `code` (default `code`).
- `client_uri`, `logo_uri`, `policy_uri` and `tos_uri`, when present, are https URLs.
- It is one JSON object in UTF-8 with no member twice. Members the library does not know are
  ignored.

A client in the client store wins: `add_client(client_id="https://...")` pre-registers a URL, and
no fetch runs for it. A document client is never written to the client store.

## Errors

The answer has a fixed text. The reason is in the log `litestar_oauth_server.cimd` at level INFO.
No address and no exception text is in the answer.

| Case | `error` | Status |
|---|---|---|
| The URL is refused | `invalid_client` | 400 |
| The fetch is refused (private address, redirect, status, type, size) | `invalid_client` | 400 |
| The document is refused | `invalid_client` | 400 |
| Timeout, network error, 5xx or 429, and no earlier valid document | `temporarily_unavailable` | 503 |
| The client sends a secret, an assertion or an `Authorization` header | `invalid_client` | 400 |

With the device grant, `describe_device`, `approve_device` and `deny_device` can raise the errors
of this table for a document client, not only the 404 they raise for an unknown code.

## Cache

The cache is in memory, one per process.

- A valid document is used for `max-age` of its `Cache-Control` header, minus `Age`.
- That time is kept between `cimd_min_ttl` (5 minutes) and `cimd_max_ttl` (24 hours).
- No `max-age`, `no-store` or `no-cache` gives 5 minutes. `Expires` and `s-maxage` are not read.
- A failed fetch is not repeated for `cimd_failure_ttl` (60 seconds).
- After a timeout or a network error, the last valid document is still used, until 24 hours
  after its last good fetch. A name that does not resolve and a failed TLS handshake count as
  network errors. A refused fetch or a refused document ends it at once.
- The cache holds `cimd_cache_size` valid documents (1024). The one read longest ago leaves
  first. Failures are kept in a second list of the same size, so refused URLs do not push valid
  documents out.
- Requests for one URL share one fetch. At most 10 fetches run at once. More get 503, or the
  last valid document when there is one.

`list_grants` never fetches. It shows the cached name, or the URL when the cache has none.

## Threats and controls

The default fetcher is `litestar_oauth_server.cimd_fetch.HttpxMetadataFetcher`. Each control has
a test in `tests/test_cimd_fetch.py` or `tests/test_cimd.py`. The tests use a fake resolver and a
fake transport.

| Threat | Control | Test |
|---|---|---|
| A URL that points at an internal service | The host is resolved. Any private, loopback, link-local, multicast, reserved, shared, unique-local, IPv4-mapped, well-known NAT64, 6to4, Teredo or ISATAP address refuses the fetch. | `test_a_host_that_resolves_to_a_special_address_is_refused` |
| A name with one public and one private address | Every resolved address must be public. | `test_one_private_address_among_public_ones_refuses_the_host` |
| DNS rebinding: a second lookup gives another address | One lookup. The connection goes to that address. TLS and `Host` keep the name. | `test_the_connection_goes_to_the_checked_address_and_keeps_the_host_name` |
| A redirect to an internal address or another host | No redirect is followed. A 3xx refuses the fetch. | `test_a_redirect_is_refused_and_never_followed`, `test_a_redirect_to_another_host_is_refused` |
| Another scheme or credentials in the URL | Only `https://` with no userinfo. | `test_a_url_outside_the_rules_is_refused_before_any_lookup` |
| Port scan of a public host | Only port 443 (`allowed_ports`). | `test_only_port_443_by_default` |
| A slow server that holds a worker | One limit of 5 seconds for DNS, connect, TLS and body. | `test_a_slow_server_hits_the_total_timeout`, `test_a_body_that_drips_slowly_hits_the_timeout` |
| A huge body | At most 5120 bytes are read. More refuses the fetch. No compression. | `test_a_stream_without_a_length_is_cut_at_the_limit`, `test_a_compressed_body_is_refused` |
| A page that is not a document | Status 200 and a JSON content type only. | `test_a_content_type_that_is_not_json_is_refused` |
| Tracking, or credentials sent out | Four headers: `Host`, `Accept`, `Accept-Encoding`, `User-Agent`. No cookie is kept. | `test_no_cookie_and_no_credential_is_sent` |
| The server calls itself | The server's own hosts are refused before the fetcher runs. | `test_the_servers_own_names_are_never_fetched` |
| Many requests for a bad URL | The failure is remembered for 60 seconds. One fetch for one URL at a time. | `test_a_failure_is_not_fetched_again_at_once`, `test_concurrent_requests_for_one_url_share_one_fetch` |
| A flood of URLs to make known clients fail | Failures do not push out valid documents. A busy server keeps the documents it has. | `test_refused_urls_do_not_push_out_valid_documents`, `test_a_busy_server_keeps_the_documents_it_has` |
| A header or a document made to crash the check | Every failure of a check is a refusal. | `test_a_hostile_document_is_never_an_unhandled_error` |
| A secret in a public document | The document is refused. | `test_a_refused_document_is_invalid_client` |
| Internal detail in an error | Fixed texts. | `test_a_refused_fetch_shows_no_internal_detail` |

Choices that are stricter than the draft:

- Port 443 only. The draft allows any port. Pass `HttpxMetadataFetcher(allowed_ports=...)` to add
  one.
- No query in the URL. The draft says SHOULD NOT.
- `client_name` is required. The MCP spec requires it of clients. The draft does not.
- Proxy settings of the environment are ignored. A proxy would connect to the name, not to the
  checked address.

## Limits

These are not defended. Decide if they are acceptable before you turn it on.

- Anyone can make the server send one GET to a public https host on port 443. The token endpoint
  needs no login. Rate-limit it at your proxy, or set `cimd_allowed_hosts`.
- The address check runs in your process. Add an egress rule in your network as a second layer.
  A service of yours on a public address that trusts your server's address is not protected.
- A NAT64 prefix of your own network is not known to the check. On an IPv6-only network with
  DNS64, an address in that prefix can reach an internal IPv4 host. Block it in the network.
- A DNS lookup that hangs keeps one thread of the event loop's thread pool until the system
  resolver gives up, also after the 5 seconds. Many such lookups can fill that pool.
- A changed document is seen late. New redirect URIs or a withdrawn document take effect when the
  cache time ends: at most 24 hours, and 5 minutes when the document sends no `max-age`.
- A client is whoever controls the URL. If the domain of a client is sold or taken over, the new
  owner is that client.
- `client_name` and `logo_uri` are claims. A client can use the name of a well-known product.
- A loopback redirect URI can be used by any program on the user's machine.
- One client cannot be blocked by itself. `delete_client` does not see document clients. Use
  `cimd_allowed_hosts`, and `revoke_family` for grants already given.
- Refresh tokens are not revoked when a document becomes invalid. The draft (section 6.1) says
  SHOULD. They are refused while the document is invalid, and work again when it is valid.
- Public clients only. `private_key_jwt` is not supported, and `jwks_uri` is never fetched.
- The cache is per process. Each worker fetches for itself.
- Only the first resolved address is tried.
- The default transport (certificate check, no proxy) has no automated test. It was checked by
  hand against a local TLS server.
- `grant_types` of a document does not limit the refresh grant. The server gives a refresh token
  to every client, registered or not.
- How long the answer takes can show whether a host answered.
- The draft can change. This follows version 03.

## Your own fetcher

Pass `metadata_fetcher=` to replace the default. It is an async callable from a URL to
`FetchedMetadata`. It raises `MetadataFetchError(reason, transient=...)` for every failure.

Your fetcher replaces every row of the table above except "The server calls itself", the cache
rows and the document checks. It must refuse private addresses and redirects, and it must have a
timeout. Any other exception from it is answered as 503 and its text is not shown.

To change one control, configure the default instead:

```python
from litestar_oauth_server.cimd_fetch import HttpxMetadataFetcher

fetcher = HttpxMetadataFetcher(timeout=3.0, allowed_ports=frozenset({443, 8443}))
```

## Sources

- [MCP authorization, 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization):
  the fields a client must publish, the `client_id` match, `invalid_client`, the metadata field.
  It links version 00 of the draft.
- [draft-ietf-oauth-client-id-metadata-document-03](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.txt)
  (2 November 2026): sections 3 (URL), 4 and 4.1 (document, secrets), 5 (auth methods), 6 (fetch,
  no redirects), 6.1 (errors), 6.2 (cache), 7 (`iss`), 8 (metadata field), 10.1, 10.7 (SSRF) and
  10.11 (5 kilobytes). It names no timeout value.
- [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207): the `iss` parameter.
- [httpx request extensions](https://www.python-httpx.org/advanced/extensions/): `sni_hostname`,
  used to connect to the checked address and still verify the certificate for the name.
