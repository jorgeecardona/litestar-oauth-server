---
title: "Reject access tokens sent in the query string with a clear error"
status: closed
scope: XS
owner: null
filed: 2026-11-20
area: guard
verify: test
blocked_by: null
fixed_in: 0.0.15
---

## MEASURED

The spec says tokens MUST NOT appear in the query string. `bearer_guard` reads only the
`Authorization` header, so such a request gets the generic 401 "bearer token required".

## Done

Decide whether a distinct error message helps clients; if so, test it. Low priority.

## Result (2026-11-30)

`bearer_guard` answers 400 `invalid_request` (RFC 6750, section 3.1) when there is no
`Authorization` header and the query has `access_token`. Test:
`tests/test_http.py::test_token_in_the_query_string_gets_400_invalid_request`.
