---
title: "Support Client ID Metadata Documents (CIMD) as a client registration method"
status: closed
scope: M
owner: null
filed: 2026-11-20
area: registration
verify: test
blocked_by: null
fixed_in: 0.0.16
---

## MEASURED

The MCP authorization spec (2025-11-25) lists Client ID Metadata Documents as a SHOULD and Dynamic
Client Registration as a MAY, kept for backward compatibility. Source:
https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization. Claude Code publishes
its client metadata at https://claude.ai/oauth/claude-code-client-metadata.
Version 0.0.1 supports only Dynamic Client Registration and pre-registered clients.

## INFERRED

Newer clients will prefer CIMD, so a server without it works only through the fallback.

## Done

A `client_id` that is an https URL is fetched, validated (the `client_id` field equals the URL,
redirect URIs pass `redirect_uri_allowed`), cached with a time limit, and the metadata advertises
`client_id_metadata_document_supported: true`. Tests include a fetch of a private IP address, which
must be refused (SSRF), and a redirect to another host, which must be refused.

## Not done on purpose

The fetch is not in 0.0.1 because an unsafe fetch is worse than no fetch.

## Result (2026-12-03)

`OAuthConfig(cimd_enabled=True)` turns it on; it is off by default. Rules from
draft-ietf-oauth-client-id-metadata-document-03 and the MCP spec of 2025-11-25. Code:
`src/litestar_oauth_server/cimd.py` (URL rules, document checks, cache) and `cimd_fetch.py`
(the httpx fetcher with the SSRF controls, extra `cimd`). Page: `docs/cimd.md`.

Tests the issue names:
`tests/test_cimd.py::test_a_client_id_on_a_private_address_is_refused` and
`tests/test_cimd.py::test_a_redirect_to_another_host_is_refused`. The other controls are in
`tests/test_cimd_fetch.py`. No test opens a socket.

Not done: `private_key_jwt`, the logo download the draft asks for (section 10.9), and revoking
refresh tokens when a document becomes invalid (section 6.1, SHOULD). `docs/cimd.md` lists them
under Limits.
