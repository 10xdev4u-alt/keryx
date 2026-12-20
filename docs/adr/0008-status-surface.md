# 0008 — The status surface as shipped

Status: accepted (2026-12-20). Supersedes the status text example, exit-code mapping and JSON
fields sketched in `docs/plan/PLAN.md` §7/§8/§11 and `docs/plan/UI.md`; refines ADR 0006. The plan
stays the historical record and is not edited to match code.

## Context

ADR 0006 fixed the surfaces and the six states. The plan's sketches predate the implementation:
they showed runtime counters (`refreshed`, `endpoint`, `upstream`, `today`) that the daemon does not
expose yet, listed `status --json --drill` though status has no drill mode, and defined exit `2` only
for absent/terminally quarantined credentials while the six-state vocabulary has five non-healthy
states a human must look at. `keryx status` (#15) also needed a read-only way to tell a healthy
credential from one that `Refresh`/`Replay` would refuse, without taking a refresh path or blocking
behind a 75-second POST.

## Decision

- `keryx status [--json]` (no `--drill`). One `cred.StatusSnapshot` is read from the authority,
  refresh journal, high-water witness and quarantine; `internal/ui` renders it as seven
  grep-friendly text lines (never more than twelve) and one deterministic JSON object from the same
  value. The snapshot carries only enums, flags, counts, timestamps and durations — no arbitrary
  strings or `[]byte` — so no token, body, header or fingerprint can reach a UI string.
- Text lines are `keryx <version> · nous portal · free tier`, `state`, `access`, `credential`,
  `journal`, `witness`, `action`. Runtime counters (`endpoint`, `upstream`, `today`) join status when
  serve exposes them; `watch` (#16) owns the 80×24 screen that renders them.
- Precedence follows the refresher: absent/unreadable authority → `UNKNOWN`; unreadable witness →
  `UNKNOWN`; witness ahead of authority → `REGRESSED`; unreadable quarantine → `UNKNOWN`; quarantine
  matching the chain → `QUARANTINED`; corrupt journal → `UNKNOWN`; journal ahead of authority →
  `REGRESSED`; matching sent journal → `UNKNOWN` (outranks `EXPIRING`); matching answered non-200
  journal classified with the refresher's `terminalOrRetryable` (`ErrChallenge` → `CHALLENGE`,
  `ErrTerminal` → `QUARANTINED`); unapplied answered 200 journal validated with the pure
  `parseTokenResponse` parser (failure or exhausted epoch → `UNKNOWN` `journal_unreplayable`);
  otherwise `exp - now < 10m` → `EXPIRING`, else `OK`. Stale or superseded journals still print
  their phase but do not set state. `Refresher.due` uses the same strict `< 10m` boundary.
- Stability: login writes authority, witness and quarantine removal under `auth.lock`. Status takes a
  non-blocking shared `flock` on the existing lock file, read-only, and never creates or writes it.
  If a writer holds the lock, the lock file appears during the read, the lock inode changes, or the
  lock cannot be checked, status returns `UNKNOWN` with `reason` `state_changing` or
  `lock_unverifiable` and unknown presences, never `REGRESSED` and never a login recommendation. If
  the lock file is absent, no writer has started; status re-checks it is still absent after reading.
- Exit codes: `0` for `OK`/`EXPIRING`; `2` for every other state (`UNKNOWN`, `QUARANTINED`,
  `REGRESSED`, `CHALLENGE`, including absent authority, `state_changing` and `lock_unverifiable`);
  `4` for misuse or an output write error. Status takes no exclusive lock, so `3`/`5` do not apply.
- Deadlines are printed with seconds (`until 12:42:18Z`), never truncated to a minute that would
  invite re-login while the token is still valid. Duration magnitudes use unsigned arithmetic so a
  year-0001 `expires_at` cannot render a negative age.

## Consequences

- Watchdogs may key on exit `2` as "a human or an inspecting retry is required"; `UNKNOWN` from an
  in-flight refresh is intentionally in that set and carries `reason: journal_sent` or
  `state_changing` so automation can distinguish it from a dead grant.
- Status can transiently report `UNKNOWN state_changing` while a login or ticker holds `auth.lock`;
  a second call after the writer finishes returns the stable state. It never blocks behind a POST.
- `docs/plan/PLAN.md` and `docs/plan/UI.md` remain the historical plan; this ADR and
  `docs/subsystems/ui.md` are the current record. A later change to the status fields, exit codes or
  state vocabulary is a new ADR.
