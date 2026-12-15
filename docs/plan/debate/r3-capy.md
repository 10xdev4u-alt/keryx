# r3 — Attacking D10

D10 is the right core feature and the wrong specification: three bugs that each destroy a live credential, one scope
error that makes the drill a lie, one failure mode a laptop hits for real. Here is the version I would write.

## The F14 input, corrected

`get_auth_status()` dispatches by **string**: `_BESPOKE_STATUS_FUNCTIONS` is built from `OAUTH_PROVIDER_FLOWS[*]
.status_fn` (`auth.py:2195-2197`), `"nous"` maps to `"get_nous_auth_status"` (`auth.py:1979-1981`), and
`auth.py:2184-2186` calls `globals()[status_fn_name]()` — invisible to any grep for `get_nous_auth_status(`. Verified
in this install's venv with `resolve_nous_runtime_credentials` swapped for a sentinel: `get_auth_status("nous")` lands
in it. `_compute_nous_auth_status` guards at `auth_nous.py:1061`, so your mtime test was non-discriminating — you ran
it ~25 minutes before `expires_at`, outside the 120s window (`auth_constants.py:70`). The discriminating command is
the same one issued at `exp < now + 120s`.

So the invariant cannot be enforced by convention when the refresher is string-reachable from any status surface:
D10 needs a mechanical guard, not a rule.

## The three bugs

**1. The HTTP status is not journaled, so recovery can write an error body as a credential.** `journal.raw = body`
records bytes but not `status`. On restart "persist from raw" then writes a 500, a Vercel 403 or an `invalid_grant`
payload over a working `providers.nous`, `agent_key` included. Journal `{status, body}`; only `200` is credential
material; classify non-200 with the `auth_nous.py:653-686` table (terminal ⟺ `invalid_grant`/`invalid_token`/
`refresh_token_reused`, or an `x-vercel-mitigated`-less 401/403 coerced to `invalid_grant`) and quarantine only on
terminal.

**2. `journal.raw` written in place makes "complete" undecidable.** Your rule is "raw exists and is complete" and you
have no completeness test; a crash mid-write leaves a truncated file at the authoritative path, and whether it parses
is luck. Use Hermes's own discipline — `mkstemp` beside the target, `fsync(fd)`, `rename` (`utils.py:326-337`) — so
existence *is* completeness. Better: **one** journal file with a `phase` field, because two files admit an
interleaving where the pair disagrees and neither is authoritative.

**3. "Persist all three stores atomically" does not exist.** `rename` makes *one* file atomic; three files are three
atomics and every crash lands in a mix. D2's corrected "write three places" is the wrong shape. One authority —
`providers.nous` — and two derived copies: the pool is re-seeded *from* the provider block
(`persist_nous_credentials`, `auth_nous.py:861-880`), the mirror is best-effort and failure-swallowing
(`auth_nous.py:452-470`). Write authority, then derive; repair derived copies on every start.

## What the journal cannot do

It cannot close the window, only shrink it: after `recv()` the only copy of the rotated token is in process memory,
and a crash between that and a durable journal write is unreachable. D10 converts unrecoverability from `p` to
`P(crash ∈ [recv, journal durable])`. Put that in the README; a design claiming "correct" writes the wrong drill.

Your "journal without raw ⇒ unknown ⇒ human" rule is right and its reason should be codified: a probe redemption *is*
the theft signature, revocation is strictly worse than an unknown-but-possibly-alive credential (it kills the chain a
future device login would inherit), and there is no introspection endpoint to ask.

Corollary you did not draw: **the timeout policy decides how often "unknown" fires.** Hermes's refresh client uses a
15s *total* timeout (`_nous_http_client`, `auth_nous.py:752-756`), so a slow-but-successful rotation is already
misread as failure. The Go refresh POST needs a 10s connect timeout and **no read deadline**, or unknown fires on bad
networks rather than on crashes.

## The failure mode nobody has mentioned

**A snapshot or backup restore resurrects a spent refresh token.** Roll back an hour (Timeshift, btrfs, a restored
backup) and `providers.nous` holds the pre-rotation token beside a journal saying `phase: clean`. Nothing notices; the
next refresh posts a spent token and revokes the chain. Not hypothetical on a laptop that keeps snapshots. Fix: a
monotonic `credential_epoch` in the provider block and the journal; if the store's epoch is lower than the last one the
daemon observed, refuse and demand device login. Keep the journal outside `~/.hermes/`, whose repair paths
(`_install_repair.py`, `_early_recovery.py`) are entitled to rewrite that tree.

## Minimal correct state machine

```
locks in order: owner.lock (O_EXCL, process lifetime, non-blocking: exit 3) then auth.lock (transaction only,
                interops with auth.py:721-733 — a different lock file buys nothing)
journal = <state-dir>/refresh-inflight.json: ONE file, tmp+fsync+rename per transition, dir fsync after
  "sent"     {epoch, sent_at, rt_fp, portal, client_id}   durable BEFORE connect()
  "answered" {…, status, body}                            durable BEFORE any store write

refresh (only path that may POST):
  lock auth.lock; re-read providers.nous       # the file is the coordination point; never cache the rt
  exp > now+120s      -> adopt, return          (a peer already rotated)
  epoch < last_epoch  -> refuse, runbook; NEVER POST
  journal(sent); connect+POST, no read deadline
   ok     -> journal(answered) -> providers.nous (tmp, fsync, rename, dir fsync)  # authority first
          -> epoch+=1, pool_reseed, mirror (best effort) -> unlink journal, dir fsync
   timeout-> leave "sent"; serve on the on-disk token if unexpired, else 503; never re-POST
boot: owner.lock, auth.lock
  "answered" -> replay {status,body}; 200 persists, non-200 classifies; unlink
  "sent"     -> unknown: unexpired token serves, else 503 + runbook; never POST
  always     -> repair pool from providers, verify epoch monotonic
```

Invariants, one test each: no POST while a journal exists; authority before derived; one `answered` reaches
`providers.nous` at most once.

## D8's drill is untestable against the real portal

A forced refresh plus a manual kill cannot reach the transitions that matter without risking the session, so D8 as
written tests the happy path twice. D10 needs a `portal_base_url` override aimed at a **stub portal** that rotates on
success, 400s `refresh_token_reused` on any reuse, and can be told to hang *after* rotating. The drill is then four
scripted SIGKILLs — before connect, after `sent`, after `answered`, mid-store-write — asserting that a fresh process
either serves or reports `unknown` and **never** re-POSTs. That override is itself an exfiltration surface (it is
where the refresh token goes): gate it as `_nous_portal_base_url` gates a network-supplied value — allowlist,
loopback or https (`auth_nous.py:890-915`) — and refuse it outside drill mode.

## Is any journal correct against a single-use rotating server?

No. The authoritative state is remote, the mutation is destructive, there is no idempotency key and no read-back, so
correctness is unavailable. The achievable property is **at-most-once redemption with an explicit unknown state** — an
availability property. That turns the kill-criterion into arithmetic: a refresh is hourly, **8,760/year**; today's
baseline is a manual re-login about monthly (≈12/year — the "~30 days" figure is nowhere in the source, so measure
it); so the whole budget for `unknown` is `12/8760 ≈ 0.14%` per refresh, and shipping should mean ≤2 forced logins a
year in logs. Two hard kill criteria beside it: (a) any path that re-POSTs a token whose outcome is unknown —
abandon, the journal is not working; (b) any divergence from `auth_nous.py:653-686` in terminal classification —
abandon, a wrong "terminal" wipes a working credential and a wrong "retryable" posts a spent one.

## Verdict

D10 is sound in direction, unsound in specification: three fixable bugs, one scope error, one unlisted failure mode.
With those fixed, the state machine above is as close to right as a server without idempotency allows.

Proceed — under an honest name: **credential ownership with at-most-once redemption, proxy attached**. At that framing
it beats keeping Hermes, because never-silently-redeem / always-refuse-loudly is a property Hermes cannot offer (its
refresh has no ambiguity handling, `auth_nous.py:625-630`). At the original framing — 122 MB on a volume with 21 GB
free — it does not.
