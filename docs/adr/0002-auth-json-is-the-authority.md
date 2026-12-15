# 0002 — `auth.json` → `providers.nous` is the single authority

Status: accepted (2026-12-15).

## Context

Hermes writes `providers.nous`, a derived `credential_pool.nous[0]`, a shared mirror at
`~/.hermes/shared/nous_auth.json`, and its own `lastgood.json`. Four copies, one rotating secret.
The mirror's only reader is `hermes auth add`, whose import **redeems** what it reads
(`auth_nous.py:591-620`).

## Decision

`providers.nous` is authoritative. The pool row is derived and repaired on every start. The mirror is
left stale and never read or written. keryx does not add sections Hermes did not write.

`credential_epoch` lives inside `providers.nous`, so the file and its epoch are restored together.
Before each write, the previous valid file becomes `auth.json.bak`; the backup is never a copy of a
file that failed to parse.

## Consequences

- One writer, one file, one epoch.
- If Hermes runs again (it is disabled after cutover), the derived row is stale but harmless.
- A backup/snapshot restore is detectable: epoch goes backwards, the guard refuses to POST.
- `credential_pool.nous[0]` can disagree with the authority for milliseconds; no reader may treat it
  as authoritative.

## Alternatives rejected

- Write the mirror too: a second copy whose only reader competes for the same single-use token.
- New state file owned by keryx: Hermes's own tooling and a future re-login reference would not see
  it, and the point is to keep the file the ecosystem already understands.
