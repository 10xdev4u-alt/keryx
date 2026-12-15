# r4 — PLAN.md as an executable document

Both settlements checked and both stand: the status path is string-dispatched (`auth.py:2184-2186`), and
`is_guest_state` gates on `auth_method == "anonymous"` (`anon_auth.py:169-170`), so the 428 machine is unreachable
from a `nas_user:` credential. Footnote, not a re-open: `is_anonymous_request` (`anon_auth.py:180`) keys off the
`account_tier` claim, so anonymous *error copy* can still appear for a named account. Cosmetic.

## Phases whose check passes while the feature is broken

**P4 — "one forced rotation persisted" is unfalsifiable.** Force a refresh, then run a completion: 200, because you
hold the *access* token the rotation returned. `status --json` shows a fresh `expires_at` and
`has_refresh_token: true`, both from fields that were written. Nothing reads the `refresh_token` you may have failed
to persist — its first reader is the *next* refresh, an hour later, in production. **Change:** two consecutive forced
refreshes, the second redeeming what the first wrote, plus a fingerprint match of `refresh_token` across
`providers.nous`, `credential_pool.nous[0]` and the mirror (hashes, never tokens). One rotation proves the network;
only the second proves the store, and the store is the product.

**P1 — the four SIGKILL drills pass vacuously.** Every assertion is "never re-POSTs / reports unknown", which a
daemon that never refreshes satisfies perfectly. Add a positive control: happy path through the stub ⇒ exactly one
POST, `epoch` incremented, journal unlinked, stores updated, and a *second* refresh using the rotated token.

**P2 — "compare shape to auth.json" compares keys, not values.** All 17 keys can be present and the store unusable:
`agent_key` absent, `expires_at` set to `obtained_at+3600` instead of the JWT `exp` (they agree today, which is why
this hides), `scope` missing. Assert what Hermes validates: `agent_key == access_token`, `expires_at == jwt.exp`,
`scope` contains `inference:invoke`, `tls`, `active_provider == "nous"`, pool fingerprint equal.

**P3 — "tail shim proven against a synthetic stream"** passes if the shim never fires. Assert "the frame was
appended to a stream that lacked it", not "the stream completed".

## The line I would bet on

`POST (connect 10s, no read deadline)` in §4.3, combined with §4.2's "`auth.lock` held **across** the POST". A
portal that accepts the connection and then stalls holds the exclusive auth lock indefinitely, and "no read deadline"
was my suggestion — meaning no *read* deadline, not no deadline at all. The failure is not the hang, it is the chain
after it: every 401 queues behind one stuck flight, nothing serves past `expires_at`, `/health` flips to
`unknown`-ish, the watchdog fires its "run `nous-relogin`" notification, and the human does the one thing that turns
a transient into a revocation. **One-line change:** a total deadline (60-90 s) on the refresh POST. It is safe
*because* the journal is durable before the POST — that is the entire point of writing it first — so a timeout is a
clean `unknown`, never a lost rotation.

Two more one-liners of the same character: **`ReadWritePaths` must name the directory, not the file** — §6 grants
write on `~/.hermes/auth.json`, but temp-file-beside-target then `rename` needs write on `~/.hermes`, so every refresh
fails `EROFS` (use `%h/.hermes`); and **`--drill` must force a state dir** — §6 gates `--portal` on `--drill` but not
`--drill` on anything, so a stub run pointed at the real store replaces the live credential with a stub-issued one.
Refuse `--drill` unless `--state-dir` resolves outside `~/.hermes`.

## Sequencing

- **The 8646 trial burns the rollback, and §10 does not say so.** The step-1 instance refreshes within the hour, so
  "rollback before the first rotation" is true for the first ~60 minutes and never again. Bound the trial to <50 min
  against a fresh token, or say plainly that the trial *is* the commit point.
- **Move the real-portal gate to 8646.** P4 bundles "one forced refresh, live SSE across refresh" with "200 on 8645
  with Hermes stopped", so the gate runs after Hermes is down — the one ordering where a failure is an outage.
  Gate on 8646 during step 1; step 2 becomes a port swap.
- **P1's drills need a binary P3 builds.** "Serve on-disk token if unexpired, else 503" and "no POST on boot" live
  behind `serve`. Drive them from a test entry point, or move `serve`'s skeleton into P1.
- **P2's real login may retire the live grant, before any gate could catch it.** A fresh device grant with
  `client_id=hermes-cli` may invalidate the current one. "Scratch state dir" also does not isolate Hermes's side:
  `HERMES_SHARED_AUTH_DIR` still points at the live mirror, and `auth add` imports that mirror with
  `force_refresh=True` (`auth_nous.py:591-620`) — it *redeems* it. Make P2 stub-only; first real login is P4.
- **Step 3 replaces the watchdog in the same breath as the cutover**, so a wrong `/health` disables the thing that
  would have restarted you. Keep the `ss` watchdog 24 h past the swap.
- **§13.1 blocks P0.** "/tmp is tmpfs, repo TBD" means P0 has nowhere to live. Decide before the phase starts.

## What a person at 2am is missing

1. **The notification tells them to run a script the plan deletes.** The watchdog's unhealthy branch prints "Run
   `nous-relogin`" (`hermes-proxy-watchdog:107-114`), and that script exists only to run `hermes auth add nous` while
   parking the mirror (`nous-relogin:12-20`). Change the text in the same commit or the first instruction is dead.
2. **"Do nothing" is missing, and it is the right answer for one of the six states.** `unknown` with an unexpired
   access token means *serve and wait*; re-login now burns a chain that would have healed. Name the forbidden action
   and the timestamp that unlocks it (`access_expires_at`).
3. **You cannot tell a stub run from production.** `status --json` prints `epoch` and `journal_phase`, not
   `portal_base_url` or `drill`. Two fields and a 2am reader knows whether to panic.
4. **`RestartPreventExitStatus=2`.** §7 makes exit 2 "what systemd's restart limiter sees" — the watchdog's header
   documents that exact outcome: ten restarts in five minutes, then failed forever with OpenCode on a closed port.
5. **One command to find stray refreshers**, verbatim in the runbook: `grep -rn 'oauth/token' ~/.local/bin
   ~/.config/systemd/user` plus `ss -ltnp 'sport = :8645'`. It is the invariant the design rests on and nothing
   tells a human how to check it.
6. **`--paste` is load-bearing and still an open decision.** §13.4 asks whether to build what §8's runbook already
   depends on. Mandatory in v1: it is the only recovery with no browser.

## Cut

- **`/health`'s 3 s reachability probe.** It makes the endpoint slowest exactly when things are bad, duplicates
  `doctor`, and cannot distinguish "portal down" from "DNS broken". Report disk state only.
- **`doctor`.** Fold its checks into `status --json` plus `--drill`; four CLI surfaces for one job is over-built.
- **Writing the shared mirror at all.** Its only consumer is `hermes auth add`'s import, which *redeems* what it
  reads (`auth_nous.py:591-620`) — the plan spends a state machine preventing a second refresher and then keeps one.
  Write `providers.nous` and the pool; drop Derived 2.
- **Creating `credential_pool` when absent.** Re-seed an existing pool row; never add a section Hermes did not write.
- §11.5 is an operator note, not a kill criterion; §13 should be two lines, not six. And "~1,100 lines" undercounts
  by its own r2 arithmetic — `login` alone is 250-350 — so re-baseline the week before it becomes three.

## One substantive correction

The account is `paid_access=false`, `rate_limit_source=free_hermes_agent`, **50 rpm / 500 k tpm**, and §0/§6 still
call it a "subscription credential". Operationally that is a low ceiling for an agent that fans out: 429s pass
through untouched (correct), and the "live SSE across a refresh" drill is exactly what trips it. Size drill, kill
criterion 5 and expectations to 50 rpm — and stop calling a free tier a subscription.
