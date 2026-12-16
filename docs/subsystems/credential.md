# Credential subsystem

Source: `internal/cred/`. Plan: [PLAN.md §4](../plan/PLAN.md). This page is the truth model; the plan
is the derivation.

## The three facts that shape everything

1. The stored `access_token` **is** the inference bearer. A direct request with it succeeds with no
   Hermes process running.
2. Refresh tokens are **single-use and rotate**. A wrong redemption returns `refresh_token_reused`
   and revokes the chain. There is no second chance and no server-side undo.
3. The only copy of a rotated token after `recv()` is in memory. A crash before the durable journal
   write is unrecoverable; every other interval is recoverable.

## Files

| Path | Role | Written by |
|---|---|---|
| `~/.hermes/auth.json` → `providers.nous` | **the authority**: access token, refresh token, expiry, scope, `obtained_at`, `expires_in`, `credential_epoch` | keryx only, atomically |
| `~/.hermes/auth.json.bak` | previous **valid** authority, renamed into place before each write | keryx, same write |
| `~/.hermes/auth.lock` | the file Hermes also locks (`auth_path.with_suffix(".lock")`, `auth.py:729`); `flock(LOCK_EX)` held across the POST | keryx, Hermes |
| `~/.hermes/auth.json` → `credential_pool.nous[0]` | **derived** row, re-seeded from the authority on every start | keryx best-effort |
| `~/.local/state/keryx/refresh-inflight.json` | the journal: `phase: sent \| answered`, epoch, fingerprints, status, body, edge header | keryx, atomically |
| `~/.local/state/keryx/credential-epoch` | the last epoch this process applied for one refresh-token chain (fingerprint), out of reach of an `auth.json` restore | keryx, atomically |
| `~/.hermes/shared/nous_auth.json` | stale mirror. **Never read, never write.** Its one reader redeems what it reads | nobody |

The journal sits outside `~/.hermes` because Hermes repair paths may rewrite that tree.

## State machine (the short form)

```
refresh(why):                          # why = ticker | 401 | force
  lock auth.lock, fail closed          # contention -> exit 5, never POST
  re-read providers.nous
  high-water epoch > disk epoch     -> refuse (backup restore), runbook
  journal for another credential     -> discard, it describes a session that is gone
  journal sent, later disk epoch     -> discard: an accepted refresh rotates, so it never was
  journal sent, same credential      -> unresolved: never POST (re-login changes the token)
  journal answered 200, same epoch+1 -> already applied: unlink, no write, no POST
  journal answered else              -> classify, unlink, return (never outlive a re-login)
  disk_rt_fp != rt_fp_seen           -> adopt peer's rotation
  why=="ticker" and >10m left        -> return, nothing stale
  why=="401" and a fresh different access token is on disk -> retry, no refresh
  journal{sent} durable     -> POST, 10 s connect / 75 s total
  200                       -> journal{answered,200,body,mitigated} durable -> apply -> epoch+=1
  timeout                   -> stay "sent": unknown; serve if unexpired; never re-POST
  non-2xx                   -> classify, unlink; terminal -> sign-in, else retryable
```

Boot replays `answered` and discards it if the authority already carries its epoch — replay is
idempotent, so a crash between the write and the unlink cannot apply a 200 twice. A `sent` journal is
never re-POSTed; it stops blocking once a re-login or peer rotation replaces its refresh token, or
once the authority's epoch moves past the epoch the POST was made at (an accepted refresh rotates, so
the POST provably never was), which is why one failed attempt cannot latch refresh forever. The
derived row is repaired from the authority. `~/.local/state/keryx/credential-epoch` records the last
epoch this process applied: it moves forward within a chain and is replaced when the chain changes,
so a restored `auth.json.bak` is refused even when no journal survives. The witness names the
refresh-token chain it belongs to: a Hermes re-login mints a new token and drops `credential_epoch`,
so its first apply replaces the witness instead of being refused forever, while a pre-keryx `.bak`
that carries the chain's previous token is still refused. The ticker gate is a flat 10 minutes: the
plan's jitter exists to break a herd, and one-owner means there is no herd. One state directory
belongs to one authority; a second authority sharing it has a lower epoch and is refused with the
same restore-shaped `ErrEpochRegressed` by design — the state dir is per daemon, not per user.

## Invariants, one test each

- No POST while a journal for the current credential is unresolved.
- The authority is durable before any derived copy.
- One `answered` reaches `providers.nous` at most once.
- A non-200 body can never become a credential.
- Exactly one POST per refresh under 50 concurrent 401s.
- An unparseable store is `unknown` and is **never overwritten**.
- Restoring `.bak` reports `epoch_regressed` and refuses to POST (high-water epoch, not the file).
- A reset after the POST is `unknown`, never "not sent"; only a dial failure clears the record.

## Failure vocabulary

`terminal` = `invalid_grant`, `invalid_token`, `refresh_token_reused`, or 401/403 without
`x-vercel-mitigated`. Everything else is transient. A 428 is neither: it is a kill criterion.

## What this subsystem must never do

Read the stale mirror. Mint a token from `/api/anonymous/token` (the account is not anonymous and
never will be). Retry a terminal code. Refresh on a status read. Treat a missing file as an empty
credential. Write when the authority does not parse. Treat a reset or timeout as "not sent".

## Open window, stated honestly

`recv() → journal{answered} durable` is unclosable without a server-side primitive Nous does not
offer. The journal shrinks "always fatal" to that interval. No document claims otherwise.

A `.bak` written after the first Keryx write carries the epoch of the current chain, so restoring it
is caught with zero POSTs; a `.bak` from before a re-login is another chain and costs one. The
pre-Keryx `.bak` written by that first write holds the chain's previous token and no epoch: the
witness sees a different chain, lets one attempt through, the portal answers `invalid_grant`, and the
witness survives. The runbook therefore says: never restore a `.bak` that predates the first Keryx
write; re-sign-in instead. Closing that last window needs a fact the file does not carry, so it is a
drill item, not a unit test.
