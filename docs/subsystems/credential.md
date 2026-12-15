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
| `~/.hermes/auth.json` → `providers.nous` | **the authority**: access token, refresh token, expiry, scope, `credential_epoch` | keryx only, atomically |
| `~/.hermes/auth.json.bak` | previous **valid** authority, renamed into place before each write | keryx, same write |
| `~/.hermes/auth.lock` | the file Hermes also locks (`auth_path.with_suffix(".lock")`, `auth.py:729`); `flock(LOCK_EX)` held across the POST | keryx, Hermes |
| `~/.hermes/auth.json` → `credential_pool.nous[0]` | **derived** row, re-seeded from the authority on every start | keryx best-effort |
| `~/.local/state/keryx/refresh-inflight.json` | the journal: `phase: sent \| answered`, epoch, fingerprints, status, body | keryx, atomically |
| `~/.hermes/shared/nous_auth.json` | stale mirror. **Never read, never write.** Its one reader redeems what it reads | nobody |

The journal sits outside `~/.hermes` because Hermes repair paths may rewrite that tree.

## State machine (the short form)

```
refresh(why):
  lock auth.lock, fail closed          # contention -> exit 5, never POST
  re-read providers.nous
  disk_rt_fp != rt_fp_seen  -> adopt peer's rotation
  why=="401" and a different access token is on disk -> retry, no refresh
  epoch < journal.epoch     -> refuse (backup restore), runbook
  journal{sent} durable     -> POST, 10 s connect / 75 s total
  200                       -> journal{answered,200,body} durable -> apply -> epoch+=1
  timeout                   -> stay "sent": unknown; serve if unexpired; never re-POST
  non-2xx                   -> journal{answered,...}; terminal -> quarantine, else backoff
```

Boot replays `answered`, refuses to POST on `sent`, and repairs the derived row.

## Invariants, one test each

- No POST while a journal exists.
- The authority is durable before any derived copy.
- One `answered` reaches `providers.nous` at most once.
- A non-200 body can never become a credential.
- Exactly one POST per refresh under 50 concurrent 401s.
- An unparseable store is `unknown` and is **never overwritten**.
- Restoring `.bak` reports `epoch_regressed` and refuses to POST.

## Failure vocabulary

`terminal` = `invalid_grant`, `invalid_token`, `refresh_token_reused`, or 401/403 without
`x-vercel-mitigated`. Everything else is transient. A 428 is neither: it is a kill criterion.

## What this subsystem must never do

Read the stale mirror. Mint a token from `/api/anonymous/token` (the account is not anonymous and
never will be). Retry a terminal code. Refresh on a status read. Treat a missing file as an empty
credential. Write when the authority does not parse.

## Open window, stated honestly

`recv() → journal{answered} durable` is unclosable without a server-side primitive Nous does not
offer. The journal shrinks "always fatal" to that interval. No document claims otherwise.
