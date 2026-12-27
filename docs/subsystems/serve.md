# Serve subsystem

Source: `cmd/keryx/serve.go`, `internal/owner/`. Plan: [PLAN.md §3–4, §7](../plan/PLAN.md).
Claim: [ADR 0007](../adr/0007-owner-claim-is-flock.md).

## Shape

`keryx serve [--addr 127.0.0.1:8686]` is one process with two halves. The command owns everything
stateful — the claim, the journal replay, the token read, the refresh — and the handler in
`internal/proxy` owns none of it. The handler is the same value the tests drive; serve only binds it.

`keryx serve --drill --portal-url http://127.0.0.1:8687` is the stub-portal form. It needs the same
throwaway sandbox as the drill commands and points both its inference upstream and its refresh portal
at that one loopback stub.

`keryx` with no arguments still prints usage. The plan's `[serve]` default is deliberately not taken:
a bare `keryx` in a terminal must not start a daemon that holds the claim and the port. The unit names
the subcommand.

## Flags and destinations

| Invocation | Inference upstream | Refresh portal | Requirements |
|---|---|---|---|
| `keryx serve [--addr …]` | `defaultInferenceURL` | `defaultPortalURL` | none; both hosts are the compiled-in pair |
| `keryx serve --drill --portal-url URL [--addr …]` | `URL` | `URL` | `URL` is loopback http/https and the sandbox checks pass |

Without `--drill`, `--portal-url` is refused with exit 4 before anything is bound, created, claimed or
locked — including for loopback, plaintext, https and the compiled-in portal URL itself. There is no
operator-chosen destination in production: an override is how a refresh token reaches a host nobody
vetted, and the default pair is the only pair `serveWiring` can produce outside `--drill`.

Under `--drill`, `--portal-url` is required (omission would otherwise leave production's real portal as
the default), must pass the shared `cred.ResolvePortalURL`/`cred.ValidatePortalURL` rule — http or
https, a loopback host in any spelling login's drill guard accepts, no userinfo, query or fragment —
and the authority and state directory must pass the same throwaway checks as `keryx drill` and
`keryx login --drill`: `KERYX_STATE_DIR` is a directory inside one directory of its own under the temp
dir, `HOME` is inside that same parent, neither the authority nor the state directory resolves out of
it by a symlink, and any existing journal belongs to this authority's chain. A destination or sandbox
refusal leaves no state directory behind. The command arms `cred.EnableDrillSeam(root)` only after those checks pass, so
`KERYX_DRILL_PAUSE` can park the drilled daemon inside its sandbox; production serve never arms it.
The drill uses `proxy.NewDrillClient` and `cred.NewDrillClient`, so an exported proxy cannot receive
the stub's traffic. One stub serves both roles: its inference routes answer only the current access
token and return `401` for a stale bearer, which is what drives the refresh path.

## Boot order

| # | Step | Failure |
|---|---|---|
| 1 | flag validation: `--addr` names a loopback host; `--portal-url` is refused without `--drill`; `--drill` requires a loopback `--portal-url` and a throwaway sandbox | exit 4; nothing is created, claimed, locked or bound |
| 2 | claim `<state-dir>/owner.lock` | exit 3 when another keryx holds it |
| 3 | read the authority once | exit 2, `run keryx login` |
| 4 | `cred.ProveExclusion` on `auth.lock` | exit 4 for a filesystem without working `flock`; exit 5 while a peer refreshes |
| 5 | require a portal URL | exit 4 when `serveOptions.portal` is nil; a refresh would have nowhere safe to POST |
| 6 | `Replay()` the journal | exit 2 for a state a human must decide, including `cred.ErrWitnessUnreadable` when `<state-dir>/credential-epoch` cannot be read or parsed, `cred.ErrQuarantineUnreadable`, or `cred.ErrTerminal` when `<state-dir>/credential-quarantine.json` quarantines the current grant; `cred.ErrUnknownOutcome` and `cred.ErrPossiblySpent` are nonfatal (log, serve the on-disk token, exit 0); exit 5 for a peer's lock |
| 7 | bind `--addr` | exit 3 when the port is in use; otherwise 4 |
| 8 | build the handler with the **bound** address | exit 4 |
| 9 | serve until SIGINT/SIGTERM | exit 0 |

The address and destination checks come first so a daemon told to listen on `0.0.0.0`, given a portal
URL outside `--drill`, or handed a sandbox that is not throwaway never creates a state directory, takes
a lock, or opens a socket on its way to refusing. The single read comes before the replay so a fresh
machine gets "run `keryx login`" rather than an error about a lock inside a directory that does not
exist yet.

An unreadable witness (`cred.ErrWitnessUnreadable`) refuses startup: serve does not open the port
and exits 2, naming the witness and `docs/runbook/login.md`. This is deliberately distinct from a
sent journal (`cred.ErrUnknownOutcome`) and an answered possibly-spent journal
(`cred.ErrPossiblySpent`), where boot logs the refusal and serves the unexpired on-disk token without
re-posting; once that token expires the request path returns 503. A quarantine that names the current
grant (`cred.ErrTerminal` from `Replay`) or a quarantine that cannot be read
(`cred.ErrQuarantineUnreadable`) also exits 2 before the port opens: the portal already rejected this
grant, and a login is the only repair.

The handler is built from `ln.Addr()`, never from the configured string: `--addr 127.0.0.1:0` has no
port until the kernel picks one, and the Host gate compares against the port that was actually bound.
Passing the configured value would give a daemon that refuses every request it serves.

## The owner claim

One process per state directory. The claim is `flock(LOCK_EX|LOCK_NB)` on
`<state-dir>/owner.lock`, held for the process's life; the kernel releases it on death. The file
records the holder's pid, and that pid appears in the refusal message, but the pid is not the claim:
a stale file is not an owner, and the next start succeeds. [ADR 0007](../adr/0007-owner-claim-is-flock.md)
explains why this is not the plan's `O_EXCL` file.

The loss is not fatal for a would-be second daemon: the refresh path has its own lock and journal, so
two daemons would not redeem twice. What they would do is race the journal and the witness and leave
no answer to "which one is running". The claim is taken before the replay for that reason: a losing
process that replayed on its way out would be a second writer after all.

The state directory is created `0700` by the claim. The authority stays where it is —
`~/.hermes/auth.json` — because the claim is about the state, not the credential.

## Serving the credential

`diskCredential` reads `providers.nous` on **every** request. That is deliberate: during the 30-day
coexistence Hermes can rotate `auth.json`, and a cached access token would keep presenting the spent
one until the next restart. The read is a few kilobytes at most, once per request, and the token it
returns is exactly what the proxy forwards. The returned `proxy.Token` also carries the authority's
`credential_chain` so a 401 on this request can only be answered by the same login chain.

A read failure is the proxy's `503 credential_unavailable`; the daemon log carries the reason, and the
client body points at the runbook. An expired token is **not** refused here: the portal will answer
`401`, and the 401 path refreshes. The exceptions are the unknown/possibly-spent journal below and a
grant quarantined after a terminal refusal: `AccessToken` checks `cred.CheckQuarantine` on every
request, so while the daemon is running a quarantined grant returns `503 credential_unavailable`
without touching the upstream or POSTing again. A restart refuses at boot with exit 2 (below) instead
of binding. The quarantine check is unconditional: it stops serving a quarantined grant immediately
even if its access token is still unexpired, because an unexpired bearer would otherwise let requests
reach the 401 path and re-POST the rejected grant. A login replaces the grant and clears the
quarantine. A matching answered possibly-spent journal is checked once the token is expired: it
returns `503 credential_unavailable` with an `ErrUnknownOutcome` refusal naming the state safely (no
answer body), so an expired token cannot invite a 401 refresh; while the token is unexpired it is
served and an upstream 401 reaches `Refresh`, which refuses through the same journal with zero POSTs.

Refresh POSTs go to the credential portal, not the inference upstream. In production `serve` sets
`Refresher.PortalURL` from `defaultPortalURL` in `cmd/keryx/login.go`
(`https://portal.nousresearch.com`) and the proxy forwards traffic to `defaultInferenceURL`
(`https://inference-api.nousresearch.com`). The refresh token is a secret for the portal and must
never reach the inference host. `serve` refuses with exit 4 when `serveOptions.portal` is nil,
because a refresh would have nowhere safe to POST. Under `--drill` both fields are the validated
loopback stub URL, so the same two-role separation is exercised against one test process. The tests
inject separate upstream and token endpoints and assert the upstream sees zero refresh POSTs; the
drill test points both at the stub and asserts the stub sees the forwarded request and the refresh.

`Refresh` is the 401 half. It passes the failed `proxy.Token`'s value and chain to
`cred.Refresher.Refresh` as a `cred.TokenHandle`, and hands it a context detached from the client with
`context.WithoutCancel`, because a disconnect must cancel the answer, never a POST that may already
have spent the token. A login that replaced the grant while the request was in flight makes the
refresher return `ErrChainReplaced` or `ErrChainUnknown` before any journal or POST, so the proxy
forwards the original 401 untouched; a peer rotation that preserved the chain still adopts or
redeems and retries. The refresher's own bounds (30 s lock wait, 75 s POST) are the only deadline;
detaching does not create an unbounded goroutine.

## Proactive refresh

A ticker starts with the listener and asks the refresher for a scheduled refresh every `tickerEvery`
(one minute). Due-ness is not reimplemented in `serve`: `cred.Refresher` returns without a POST while
the token has more than its ten-minute window left. A daemon that has been running across the
boundary therefore refreshes between nine and ten minutes before expiry. A credential that is
already inside the window when the daemon starts waits up to one tick (one minute) for its first
attempt, and a token whose tick fails is still served until the 401 path or expiry handles it.
`serveOptions.refreshEvery` is the test override for the period.

A ticker tick uses the same single-flight refresher and the same shutdown gate as a 401. A failed
tick never stops the server or the loop: each distinct failure is logged once per streak
(`ticker: ...`) and retried on the next tick, while requests keep being answered from the token on
disk. A success or a changed refresh token resets the streak. A lock held by a peer (`ErrLocked`),
an edge challenge (`ErrRetryable`), and a failure before the POST are retried this way; `ErrLocked`
is logged even before the token is due because cred takes the lock before its due check.

A ticker refusal that names a grant is not re-POSTed automatically for that refresh-token
fingerprint. Terminal refusals are durable: cred records `credential-quarantine.json`, and
`Refresher.Refresh`, `Replay` and serve's `AccessToken` refuse that grant across restarts and on the
401 path until a login replaces it (see `docs/subsystems/credential.md`). The quarantine has no
automatic time bound, so a terminal refusal misclassified from an ambiguous answer costs a login
before proactive refresh or serving resumes for that chain. `ErrPossiblySpent` (a 5xx or unrecognised
non-2xx after the POST, which also wraps `ErrRetryable` and may have consumed the single-use token) is
now durable too: `redeem` keeps its answered journal and `resolveJournalLocked` refuses the same grant
with no POST, so the ticker's in-memory skip is backed by the journal across restarts, the 401 path
refuses through the same journal, and the ticker logs once per streak while the refresh token is
unchanged. The skip clears when the authority carries a different refresh token (a new login or peer
rotation), which also makes the journal stale; a later authority epoch supersedes it. A ticker that
boots on a possibly-spent journal serves the unexpired access token and never POSTs; after expiry the
token source answers 503.

Shutdown cancels the ticker with the same context that stops the server; a tick that wakes after
cancellation is dropped before it can start a refresh, and an idle ticker does not delay a stop. A
tick whose refresh is already in flight is counted by `refreshes` and waited for like a 401 refresh.

## A journal that forbids refresh

A `sent` journal for this credential's refresh chain means a POST may have been received and not
answered. An answered non-200 journal whose answer did not rule out a spent token (endpoint 5xx or
unrecognised non-2xx; ADR 0010) is the durable possibly-spent state. Boot keeps either journal,
reports it, and serves the on-disk token if it is still valid. Nothing re-posts, on boot, on the
ticker, or on a 401.

Once that token expires the daemon has nothing it may send and must not buy a refresh: the request
gets `503 credential_unavailable`, with the runbook in the body. The check is per request, not a flag
latched at boot: a peer rotation discards the journal while the process runs, and a latched
"unknown" would keep answering `503` after the state healed.

`journalForbidsRefresh` mirrors `resolveJournalLocked` (`internal/cred/refresh.go`):

- a journal for a different refresh-token fingerprint describes a chain that has ended (a new login
  or peer rotation) and does not block the new credential;
- a journal ahead of the authority is the resolver's restore refusal, reported as
  `cred.ErrEpochRegressed`;
- a journal the authority's later epoch has superseded is obsolete and does not block: a newer answer
  was applied at the later epoch without rotating the refresh token, so the older record is discarded
  and the token is served;
- at the same epoch (or when the authority carries no epoch), a matching `sent` journal blocks, and a
  matching answered journal classified possibly spent
  (`cred.JournalPossiblySpent` — the same pure classifier redeem and the resolver use) blocks with an
  `ErrUnknownOutcome` refusal that names the state and never echoes the answer body. An answered 200
  journal is left for the 401 path to replay, and plain edge-retryable or terminal/challenge answers
  do not use this check; the resolver handles them when a refresh runs.

## Health

`serve` wires `proxy.Config.Health` to `diskCredential.Health` (`cmd/keryx/health.go`), which maps
`cred.ReadHealth(authPath, stateDir, now)` onto the proxy's closed health enums. The check is
disk-only: it never refreshes, POSTs, writes, or creates `auth.lock`; `GET /health` itself runs
through the proxy route gates and is answered without touching the token source, rotator or
upstream client (see [proxy.md](proxy.md) and [unit.md](../runbook/unit.md#health-contract)).

`ReadHealth` takes the stable `cred.ReadStatus` snapshot first. During this daemon's own ticker or
401 refresh, `auth.lock` is held by this process, so `ReadStatus` reports `UNKNOWN state_changing`
with unknown presences; `ReadHealth` then asks the same read-only readiness question the serving
path asks (`cred.Read`, `cred.CheckQuarantine`, unexpired `expires_at`) and reports `ok:true` with
`state:"UNKNOWN", reason:"state_changing", journal_phase:"unknown"` only if an unexpired token can
still serve. That avoids a false 503 during the ticker's 75 s refresh POST while keeping `status`
conservative. `OK`/`EXPIRING` are healthy (`EXPIRING` includes an expired token with an open refresh path);
`journal_sent`/`journal_possibly_spent` are healthy only
while the snapshot's access token is unexpired; absent/unreadable authority, witness/quarantine
problems, `REGRESSED`, `QUARANTINED`, `CHALLENGE`, `chain_unvouched` (a chainless/different witness
that no validated partial-apply journal vouches for), corrupt/unreplayable journal, `lock_unverifiable`
and an expired token blocked by a sent/possibly-spent journal are `503`.

## Shutdown

SIGINT and SIGTERM stop accepting, give in-flight requests ten seconds, then close what remains. A
completion still running after ten seconds has had its time; a daemon restart is not a reason to hold
the port. The drain is ten seconds in production and is overridable via `serveOptions.stopGrace` in
tests.

As soon as a stop is requested, serve closes the refresh gate — a handler still winding down in the
connection drain cannot start a new POST the process has stopped waiting for. It then drains
connections and waits up to `refreshGrace` (`cred.DefaultPostTimeout`, 75 s) for in-flight detached
refresh POSTs to finish recording their answer before returning 0. If one is still running after that
it logs and still exits 0; the `sent` journal keeps the successor from re-posting until a human
re-authenticates. The same gate and wait run when the listener fails on its own (exit 5).

A refresh that was already counted can be waiting out the 30 s authority lock when the stop begins,
and the POST after it gets its own 75 s budget. The ten-second drain plus the 75 s wait stays inside
the unit's `TimeoutStopSec=110s` for the common case (systemd's default is 90 s), but lock wait
plus POST can exceed it; if systemd's
stop timeout ends the process first, the journal still keeps the successor from re-posting. The bound
is a deliberate tradeoff: a counted refresh is waited for up to the budget so its answer can be
recorded, but the daemon will not wait past the budget for an answer that never arrives; the `sent`
journal then keeps the successor from re-posting until a human re-authenticates.

There is no read or write deadline on the server: a completion may think for minutes, and a deadline
here would turn a slow model into a failure. `ReadHeaderTimeout` is ten seconds, which bounds only a
client that opens a connection and stalls the request line.

## Exit codes

| Exit | Meaning |
|---|---|
| `0` | stopped by a signal |
| `2` | no credential, an unreadable authority, an unreadable credential witness, an unreadable quarantine, a quarantined grant, a terminal refusal, an epoch regression, an exhausted epoch counter, a chain the witness cannot vouch for (`ErrChainUnknown`), an unreplayable journal, a browser challenge, or a corrupt journal |
| `3` | another keryx owns the state directory, or the port is already in use |
| `4` | a non-loopback `--addr`, a `--portal-url` without `--drill`, an unsafe drill portal or sandbox, a filesystem without working `flock`, a missing portal URL, or a failed bind |
| `5` | the authority lock was contended at boot, or the listener failed after it started |

Exit 3 and 5 are restartable; the unit's `Restart=on-failure` handles 5 without a human. Exit 2 must
not burn the restart budget, which is why `contrib/systemd/keryx.service` sets
`RestartPreventExitStatus=2` and the healthcheck script does not restart on a status exit 2 (see
[`docs/runbook/unit.md`](../runbook/unit.md)).

## What is not here

- Unit installation, enabling, the old `ss` watchdog's 24 h overlap and the host cutover are human
  steps; the repository ships `contrib/systemd/` and `scripts/keryx-healthcheck.sh` only.
- An upstream or portal override outside `--drill`. Production's two hosts stay compiled in; the
  drill's single loopback stub is the only way either destination changes, and only inside the
  throwaway sandbox.

## Tests that define the subsystem

- A second serve in the same state directory exits 3 while the first keeps answering.
- A killed owner (SIGKILL, no cleanup) does not block the next start; a stale pid file is not a claim.
- The bound port, not `--addr 127.0.0.1:0`, is what the Host gate accepts.
- The authority is read on every request, so a peer rewrite is served immediately and nothing is
  redeemed.
- An `answered` 200 journal is applied before the port opens and the file is gone afterwards; a `sent`
  journal and an answered possibly-spent journal are kept and never re-POSTed.
- An answered possibly-spent (5xx/unrecognised) journal lets boot serve the unexpired access token
  with exit 0 and zero POSTs, and is kept; once the access token is expired the request is 503 with
  zero upstream or token POSTs; an upstream 401 while unexpired reaches `Refresh`, which refuses
  through the journal with zero POSTs and returns the original 401.
- A client disconnect during a refresh still completes the refresh and writes the new authority.
- An expired token with a `sent` or matching answered possibly-spent journal is `503`, and the
  upstream sees no request at all; an edge-retryable, answered 200 or stale/superseded journal does
  not use that block.
- An expired token with a `sent` journal at an older epoch than the authority's is served, while the
  same epoch stays `503`; a journal for another chain does not block, and a journal ahead of the
  authority is reported as a restore refusal.
- The production wiring `serveWiring` names the credential portal and the inference upstream
  separately, so a swap in the one line a real invocation uses fails a test; the same wiring refuses
  every `--portal-url` override without `--drill`.
- `serve --drill --portal-url <loopback stub>` points both upstream and portal at the stub, forwards a
  request there, refreshes once at the stub after a 401, rotates the authority, and ignores an exported
  proxy; no traffic targets a compiled-in host.
- `--portal-url` without `--drill` exits 4 before the state directory, owner claim, authority lock or
  listener exist, for loopback, plaintext and public URLs alike; `--drill` refuses a missing,
  non-loopback or malformed destination and a sandbox that is not throwaway.
- A refresh POST lands on the token endpoint and never on the inference upstream; the tests inject
  separate upstream and token endpoints and assert the upstream sees zero refresh POSTs.
- An unreadable credential witness refuses startup with exit 2 and no listener.
- Stop waits for an in-flight refresh and leaves `auth.json` refreshed with no journal left behind.
- The crash-drill script stops a drilled serve during the refresh it is waiting on and proves the
  successor's boot resolves the answered journal with no second POST.
- Portal error text is not echoed in logged refusal messages; only a closed-set classification
  reaches the error.
- A credential inside the ten-minute window is refreshed by the ticker before any request; a fresh
  credential is left alone.
- A lock-contended or edge-retryable ticker failure logs once per streak and retries while requests
  keep being answered. A terminal refusal is quarantined and is not re-posted for that grant until the
  refresh token changes. A possibly-spent answered 5xx/unrecognised refusal keeps its journal across
  restarts: the ticker and 401 path make zero POSTs for that grant until a new login or peer rotation
  changes the refresh token, including across an unreadable authority and a new grant whose refusal
  has the same text.
- Shutdown cancels an hour-long ticker promptly (the goroutine is observed gone), and a ticker
  refresh already in flight is waited for like a 401 refresh.
- A terminal refusal during serving quarantines the grant: the next request is 503 with no upstream
  contact or second POST, and a fresh boot refuses with exit 2 until a login clears it. A grant that
  is already quarantined at boot exits 2; an unreadable quarantine also exits 2; an access-token
  read of a quarantined grant reports the terminal refusal, and a login re-admits the new grant.
- A login that replaces the grant between a request's token read and its 401 causes no retry and
  zero POSTs (fresh or near-expiry replacement). A same-chain peer rotation between the read and the
  401 still retries with the peer's token and zero POSTs when the peer token is more than the 120 s
  freshness floor from expiry; inside the floor the credential may redeem the peer's refresh token
  instead (still same-chain). A legacy login that kept the chain marker while rewriting the witness
  without a chain id is refused with `ErrChainUnknown`, including after a peer rotates that
  replacement grant (fingerprint inequality is never evidence). The only chainless-witness repair
  accepted is an answered 200 journal from this build carrying the matching chain id at the exact
  partial-apply shape (chainless witness at the journal's epoch, authority at epoch+1, unchanged
  refresh-token fingerprint), in both `Refresh` and `Replay`; a rotated partial apply stays
  `ErrChainUnknown` until `keryx login`.
- `/health` on a real serve answers `200` for `OK`/`EXPIRING`, for `journal_sent`/`journal_possibly_spent`
  with an unexpired token, and `503` for expired-token blocking journals, quarantine, regression,
  challenge, `chain_unvouched`, corrupt/unreplayable journal and absent/unreadable authority; it
  makes zero refresh POSTs and zero upstream requests. A validated partial-apply repair journal
  does not set `chain_unvouched` (status and health remain healthy; boot/Refresh repairs it).
- During this daemon's own ticker refresh holding `auth.lock` with an unexpired token, `/health`
  answers `200` `UNKNOWN state_changing` and never starts another POST; during an expired-token 401
  refresh it answers `503` `UNKNOWN state_changing`; after recovery it returns `OK` with the same
  single refresh POST.
- `/health` does not create `auth.lock` when absent, does not rewrite an existing lock, and does
  not refresh or forward.
- `-race` clean while a server is starting, serving, and shutting down.
