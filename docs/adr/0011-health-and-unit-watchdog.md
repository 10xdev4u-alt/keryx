# 0011 — `/health`, the lock-held readiness fallback, and the sandboxed user units

Status: accepted (2026-12-21). Supersedes nothing; refines ADR 0008 (status snapshot) and the
`/health`/unit sketches in `docs/plan/PLAN.md` §5–§7/§10. Related: #18. The plan stays the
historical record and is not edited.

## Context

The plan promised `GET /health` as a disk-only surface, a sandboxed systemd user unit and a
five-minute timer/watchdog replacing the port probe. Three facts shaped the implementation:

1. The proxy must stay independent of `internal/cred` so it cannot reach the refresh path; the
   handler gets an injected `proxy.HealthFunc` (`proxy.Config.Health`) and `cmd/keryx/serve.go`
   wires it to the daemon's snapshot.
2. `cred.ReadStatus` takes a non-blocking shared `flock` on `auth.lock` and reports
   `UNKNOWN state_changing` while any writer holds the exclusive lock. The daemon's own ticker
   holds `auth.lock` for up to the 75 s refresh POST. A `/health` that called `ReadStatus` and
   mapped `state_changing` to `503` would make the five-minute timer restart a healthy daemon in a
   loop (`internal/cred/status_lock.go` records this hazard).
3. A failed `/health` must never disable the timer that restarts the daemon, and exit 2 (human
   required) must not become a restart loop.

## Decision

- **Contract.** `GET /health` is on the proxy's route table next to the four forwarded routes,
  after the same Host, route/method, Origin, Sec-Fetch-Site and 10 MB body gates. It never calls
  the token source, the rotator or the upstream client. The response is one JSON object with closed
  fields only: `ok` (bool), `state` (six-state enum), `reason` (closed enum, omitted when empty),
  `journal_phase` (`none|sent|answered|corrupt|unknown`), `checked_at` (RFC 3339 UTC). HTTP 200
  only when `ok` is true; 503 otherwise. The proxy re-validates the closed enums and forces `ok`
  false for any pair outside the allowlist, so a wiring bug cannot publish a quarantined credential
  as healthy.
- **Healthy allowlist.** `OK` and `EXPIRING` are healthy. `EXPIRING` includes an already-expired
  access token when no journal blocks refresh: `/health` reports daemon/credential ownership and an
  open refresh path, not upstream reachability. `UNKNOWN journal_sent` and
  `UNKNOWN journal_possibly_spent` are healthy while the snapshot shows an authority and an
  unexpired access token (the token still serves; once it expires they answer 503).
  `UNKNOWN state_changing` is healthy when a direct read-only probe finds a parsable authority, no
  matching quarantine and an unexpired access token. Absent/unreadable authority, unreadable
  witness or quarantine, `REGRESSED`, `QUARANTINED`, `CHALLENGE`, `chain_unvouched`, corrupt/
  unreplayable journal, `lock_unverifiable` and an expired token blocked by a
  sent/possibly-spent journal are 503. Chain vouch uses the same pure rule as Refresh/Replay:
  status/health report `UNKNOWN chain_unvouched` (503) when a witness cannot vouch for the
  authority chain, except for the validated partial-apply journal shape that Refresh/Replay can
  repair without a POST, which stays healthy.
- **Lock-held readiness.** Choose a dedicated disk-only health read (`cred.ReadHealth`) over adding
  own-lock awareness to `cred.ReadStatus`. It calls `ReadStatus` first; only on `state_changing`
  does it fall back to `Read` + `CheckQuarantine` + `expires_at > now`, mirroring the checks the
  serving path makes without `auth.lock`. It never refreshes, writes, POSTs or creates `auth.lock`;
  an existing `auth.lock` is opened read-only for the shared lock and left byte-identical. The
  snapshot fields stay `UNKNOWN/state_changing/unknown` with `ok: true`.
- **Why not own-lock awareness in `ReadStatus`.** Tracking the in-process holder in the flock
  implementation would change the conservative guarantee `status`, `watch` and future callers rely
  on, complicate the lock's release path and require rewriting the existing
  "status refuses a torn snapshot while a writer holds the lock" test to simulate a peer. The
  dedicated fallback keeps `ReadStatus` untouched and answers the narrower question `/health`
  actually asks. Tradeoff: `status` can still report `state_changing` for a moment while `/health`
  answers 200 during this daemon's own ticker refresh, and `/health` during an expired-token 401
  refresh answers 503 until the refresh completes (there is no unexpired token to confirm).
- **Units.** `contrib/systemd/keryx.service` runs `%h/.local/bin/keryx serve` with
  `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`,
  `ReadWritePaths=%h/.hermes %h/.local/state/keryx` (directories, because writes are temp+rename),
  `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `Restart=on-failure`, `RestartSec=5`,
  `RestartPreventExitStatus=2`, `TimeoutStopSec=110s`. `keryx-health.timer` fires `OnCalendar=*:0/5`, `Persistent=true`;
  `keryx-health.service` is a oneshot running `scripts/keryx-healthcheck.sh`.
- **Healthcheck.** `curl` loopback `/health` asks for the exact HTTP status and body with
  `--noproxy '*' --connect-timeout 2 --max-time 5`; healthy requires HTTP 200, one of the proxy's
  healthy normalized bodies, and `systemctl --user is-active keryx.service` saying `active`, so
  another local listener/redirect/plain 200 cannot conceal a failed unit. The accepted healthy
  bodies are `OK`/`EXPIRING` with no reason and phase `none`/`sent`/`answered`, or `UNKNOWN` with
  reason `journal_sent`/`journal_possibly_spent`/`state_changing` and matching phase
  `sent`/`answered`/`unknown`; all require `ok:true` and an RFC 3339 `checked_at`. Arbitrary
  reasons, unhealthy or contradictory combinations, and `ok:false` are rejected. A valid keryx
  health 200 while the unit is inactive warns and exits 1 without restarting, because a manual
  `keryx serve` trial or leftover process already holds the port and an explicit restart would
  only loop on `EADDRINUSE`. On a failed `/health` it reads `keryx status --json`: status exit 0
  restarts the service (`try-restart` when active, `restart` otherwise); status exit 2 or any
  other exit does not restart. The script logs only closed state/reason words and a three-digit
  HTTP status, never disables or stops the timer or daemon, and exits non-zero whenever `/health`
  failed or the unit identity check failed. The units carry no `OnFailure=`, `Conflicts=`,
  `Requires=` or `BindsTo=` coupling between health and timer. Host prerequisites (systemd 262
  verified, user-namespace sandbox proof, matching state-dir drop-ins for both `keryx.service`
  and `keryx-health.service`, rollback that disables the units and stops timer + health oneshot
  + daemon and verifies no refresh) are recorded in `docs/runbook/unit.md`.
- **Watchdog overlap.** The old `ss`-based watchdog stays for 24 h past the cutover as a human
  runbook step. Installing units, stopping Hermes and removing the old watchdog are not done by
  repository code.

## Consequences

- `/health` answers 200 during a normal proactive ticker refresh from the unexpired token while
  showing `state: UNKNOWN, reason: state_changing, journal_phase: unknown`; after the refresh it
  returns the stable snapshot. No health call refreshes, writes a file or creates `auth.lock`.
- A peer writer holding `auth.lock` does not by itself produce a restart: `/health` stays 200 if an
  unexpired token is on disk, and the healthcheck does not restart on status exit 2. A `state`
  that a human must fix (quarantine, regression, challenge, corrupt journal, absent authority)
  answers 503 and leaves `keryx.service` failed without a restart loop.
- The timer keeps running when `keryx-health.service` fails; the script never stops or disables it.
  Unit tests pin the directives and the script's decisions with fake binaries, and `make
  unit-check` (not part of `make check`) runs `systemd-analyze verify` against a staged home so it
  never touches the real `~/.local/bin`.
- Host cutover and installation remain human: this ADR ships and verifies the repo artifacts only.
