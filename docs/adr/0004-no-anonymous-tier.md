# 0004 — No anonymous or guest challenge machine in v1

Status: accepted (2026-12-15).

## Context

The Portal answers `428` with a browser challenge on some paths. A design could attempt to satisfy
it the way a browser would.

## Decision

No. The credential is `nas_user:…`, not `anon_…`; `auth_nous.py` never calls
`/api/anonymous/token`, and the 428 path requires `auth_method == "anonymous"`
(`anon_auth.py:169-170`). Building a challenge machine would be (a) unreachable for this credential,
(b) the clearest terms-of-service risk in the whole design, and (c) a much larger program.

A 428 is a **kill criterion**: stop and report, do not work around.

## Consequences

- If Nous changes the account model, keryx fails loudly instead of silently impersonating a browser.
- One whole subsystem does not exist, which is the point.
