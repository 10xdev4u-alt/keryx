# Run keryx under systemd user units

This page covers the repository-side unit artifacts: the sandboxed `keryx.service`,
the five-minute `keryx-health.timer`, the `keryx-health.service` oneshot, and
`scripts/keryx-healthcheck.sh`. Installing them, stopping Hermes, moving OpenCode to 8686 and
removing the old `ss`-based watchdog are **human cutover steps** (PLAN.md §10). Nothing in this
repository installs, enables, stops or edits a unit on the host. The step-by-step human procedure
is [cutover.md](cutover.md) (#18–#20) and [decommission.md](decommission.md) (#21).

## Shipped files and installed paths

| Repo file | Installed path | Role |
|---|---|---|
| `contrib/systemd/keryx.service` | `~/.config/systemd/user/keryx.service` | sandboxed daemon on `127.0.0.1:8686` |
| `contrib/systemd/keryx-health.service` | `~/.config/systemd/user/keryx-health.service` | oneshot health check |
| `contrib/systemd/keryx-health.timer` | `~/.config/systemd/user/keryx-health.timer` | every 5 minutes |
| `scripts/keryx-healthcheck.sh` | `~/.local/bin/keryx-healthcheck.sh` | `/health`, then `keryx status --json` and `systemctl --user` |
| built binary | `~/.local/bin/keryx` | `keryx serve`, `keryx status --json` |

The units name `%h/.local/bin/keryx` and `%h/.local/bin/keryx-healthcheck.sh`; the script resolves
`$HOME/.local/bin/keryx` by default (override with `KERYX_BIN`) and checks
`http://127.0.0.1:8686/health` (override with `KERYX_HEALTH_URL` if `--addr` was changed, and keep
the health service in step).

## Install, enable and verify (human)

```sh
make check && make unit-check          # repo-side verification first
make build
install -Dm755 dist/keryx ~/.local/bin/keryx
install -Dm755 scripts/keryx-healthcheck.sh ~/.local/bin/keryx-healthcheck.sh
install -Dm644 contrib/systemd/keryx.service ~/.config/systemd/user/keryx.service
install -Dm644 contrib/systemd/keryx-health.service ~/.config/systemd/user/keryx-health.service
install -Dm644 contrib/systemd/keryx-health.timer ~/.config/systemd/user/keryx-health.timer
# ReadWritePaths lists directories without a "-" prefix: both must exist before
# the first start or the mount namespace setup fails. `keryx login` creates
# them; create them here on a fresh host.
mkdir -p ~/.hermes ~/.local/state/keryx
systemctl --user daemon-reload
systemctl --user enable --now keryx.service keryx-health.timer
```

Do not start `keryx-health.timer` before the binary and script are installed. Verify without
touching a live credential first if the machine is still on Hermes (PLAN.md §10 step 1-2).

```sh
systemctl --user status keryx.service keryx-health.timer
systemctl --user list-timers keryx-health.timer
systemctl --user start keryx-health.service    # one check now
journalctl --user -u keryx.service -u keryx-health.service -n 50 --no-pager
curl -sS --noproxy '*' http://127.0.0.1:8686/health
keryx status --json
```

`make unit-check` runs `systemd-analyze verify` on the three shipped unit files against a throwaway
`HOME` with placeholder executables at the documented install paths, so it never needs (or writes)
the real `~/.local/bin`. `unit-check` is deliberately not part of `make check`: a CI runner may not
have `systemd-analyze`; the Go tests pin the unit directives and healthcheck decisions without it.

## Sandbox rationale (`keryx.service`)

| Setting | Why |
|---|---|
| `NoNewPrivileges=yes` | the daemon needs no privilege escalation |
| `PrivateTmp=yes` | no shared `/tmp`; nothing in keryx uses it for state |
| `ProtectSystem=strict` | root and system filesystems are read-only to the daemon; does not cover a separately mounted `/home` on every host |
| `ProtectHome=read-only` | makes `$HOME` read-only; the two `ReadWritePaths` below carve out the only writable directories |
| `ReadWritePaths=%h/.hermes %h/.local/state/keryx` | **directories, not files**: `Write` creates a temp file beside `auth.json` and `rename`s it, and the journal, witness and quarantine live in the state dir; a file entry would make every refresh `EROFS` |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | loopback listeners/outbound HTTPS and the local sockets only |
| `TimeoutStopSec=110s` | shutdown may drain 10 s plus wait 75 s for an in-flight refresh answer; 110 s leaves margin inside systemd's default |

Restart policy: `Restart=on-failure`, `RestartSec=5`, `RestartPreventExitStatus=2`. Exit 5 (lock
contended at boot / listener failure) and exit 3 (already running or port busy) restart after five
seconds. Exit 2 (absent or unreadable authority, unreadable witness or quarantine, quarantine,
regression, challenge, corrupt journal, `chain_unvouched`) is a human decision: it must not burn
the restart budget or hide itself in a restart loop. The healthcheck script also refuses to restart
on a status exit 2.

## Host prerequisites and state-directory overrides

- **Systemd version and namespaces.** The units are verified with `systemd-analyze verify` on
  systemd 262 here. `ProtectSystem=strict`, `ProtectHome=read-only` and `PrivateTmp=yes` in user
  services rely on the host's unprivileged user namespaces being enabled; systemd's behavior for
  user-service filesystem sandboxing depends on that kernel feature (some versions only make
  filesystem namespacing available to user services with `PrivateUsers=`). `ProtectSystem=strict`
  alone is not enough on hosts where `/home` is a separate mount: the shipped units also set
  `ProtectHome=read-only`, and the `ReadWritePaths` carve-outs keep only `.hermes` and the state dir
  writable. Before enabling on a host, run `make unit-check` and verify the sandbox actually holds:
  `systemctl --user show -p ProtectSystem -p ProtectHome -p PrivateTmp keryx.service
  keryx-health.service`, then run an ordinary write outside the two allowed directories in the same
  sandbox, capturing its output. `systemd-run -p` does not expand `%h`, so pass absolute paths:
  ```sh
  if out=$(systemd-run --user --wait --pipe \
    -p ProtectSystem=strict -p ProtectHome=read-only \
    -p "ReadWritePaths=$HOME/.hermes" -p "ReadWritePaths=$HOME/.local/state/keryx" \
    /bin/sh -c 'touch "$HOME/.keryx-sandbox-probe"' 2>&1); then
    rc=0
  else
    rc=$?
  fi
  printf '%s\n' "$out"; echo "exit=$rc"
  ls -la "$HOME/.keryx-sandbox-probe" 2>&1 || true   # must be "No such file or directory"
  ```
  The probe passes only when the command fails, the file does not exist, **and** the output names a
  read-only filesystem error (for example `Read-only file system`). A startup failure such as
  `Failed to set up mount namespacing`, `status=226/NAMESPACE`, or `Invalid ReadWritePaths` is **not**
  proof — the sandbox did not run; a successful touch means sandboxing is not active. In either
  failure case fix the host (user namespaces/systemd) before trusting the unit. Also verify the
  positive side — the two allowed directories stay writable and `auth.json` readable inside the same
  sandbox (exit 0):
  ```sh
  systemd-run --user --wait --pipe \
    -p ProtectSystem=strict -p ProtectHome=read-only \
    -p "ReadWritePaths=$HOME/.hermes" -p "ReadWritePaths=$HOME/.local/state/keryx" \
    /bin/sh -c 'touch "$HOME/.local/state/keryx/.sandbox-probe" && rm "$HOME/.local/state/keryx/.sandbox-probe" && touch "$HOME/.hermes/.keryx-sandbox-probe" && rm "$HOME/.hermes/.keryx-sandbox-probe" && test -r "$HOME/.hermes/auth.json"'
  echo "allowed-dir probe exit=$?"
  ```
  Every step is chained with `&&`, so a failed state-dir write, `.hermes` write or cleanup
  fails the probe (test `auth.json` readability alone only proves reads). Also verify
  `keryx-health.service` has the same `ProtectSystem=strict`, `ProtectHome=read-only` and
  `PrivateTmp=yes`; it needs no `ReadWritePaths`. The repository does not set `PrivateUsers=yes`
  explicitly; newer systemd may create an implicit user namespace for `ProtectHome`/`ProtectSystem`
  in user units, and the probe above is the host-side proof. With a non-default state directory,
  substitute that directory in `ReadWritePaths` **and** in the positive probe's `touch`/`rm` paths;
  keep the negative probe target outside both allowed directories (for example
  `$HOME/.keryx-sandbox-probe`).
- **State directory override.** The unit's `ReadWritePaths=%h/.hermes %h/.local/state/keryx`
  matches keryx's default state directory. `cred.StateDir` resolves `KERYX_STATE_DIR` first, then
  `$XDG_STATE_HOME/keryx`, then `~/.local/state/keryx`. If the daemon uses a non-default
  directory, **both** services must point at it: `keryx.service` needs it writable (its owner lock
  and journal/witness/quarantine writes), and `keryx-health.service` runs `keryx status --json`,
  which must read the same journal/witness/quarantine. If the health service keeps reading the
  empty default directory it can report `OK` while the daemon's own directory holds a quarantine
  or corrupt journal, and the timer would keep requesting fruitless restarts. Give both services
  the same environment with drop-ins, for example:

  ```ini
  # ~/.config/systemd/user/keryx.service.d/state-dir.conf
  [Service]
  Environment=KERYX_STATE_DIR=%h/.local/state/keryx-alt
  ReadWritePaths=%h/.hermes %h/.local/state/keryx-alt
  ```

  ```ini
  # ~/.config/systemd/user/keryx-health.service.d/state-dir.conf
  [Service]
  Environment=KERYX_STATE_DIR=%h/.local/state/keryx-alt
  ```

  `ReadWritePaths` entries are directories, not files, and must exist before start. If you set
  `XDG_STATE_HOME` instead, set the same `XDG_STATE_HOME` in both drop-ins and whitelist
  `$XDG_STATE_HOME/keryx` (the `/keryx` subdirectory `cred.StateDir` appends), not the parent
  unless that is the directory you mean to allow. `keryx-health.service` only reads, so it needs
  no `ReadWritePaths`. If `--addr` changes the port, set `KERYX_HEALTH_URL` for
  `keryx-health.service` to the same address.
- **Service path.** `keryx` and `keryx-healthcheck.sh` are installed at `%h/.local/bin/...` as in
  the install commands above; `systemd-analyze verify` runs against a staged throwaway HOME so it
  expects those paths, not the host's real `~/.local/bin`.

## `/health` contract

`GET /health` is answered locally by the proxy (`internal/proxy/health.go`) through an injected
disk-only checker (`Config.Health`), wired in `cmd/keryx/serve.go` to `cred.ReadHealth`. The
handler is gated like every other route: Host must be a loopback name on the bound port, the method
must be `GET` (anything else is the same `404 not_found` as an unknown path), `Origin` must match
the `Host` authority over `http`, `Sec-Fetch-Site` must be absent/`none`/`same-origin`, and the
shared 10 MB body cap applies. It never calls `AccessToken`, the rotator or the upstream client.

Response headers: `Content-Type: application/json`, `Cache-Control: no-store`. HTTP `200` only
when `ok` is `true`; `503` otherwise. The body is one small closed-field object:

```json
{"ok":true,"state":"OK","journal_phase":"none","checked_at":"2026-12-21T12:00:00Z"}
```

| Field | Type | Values |
|---|---|---|
| `ok` | bool | `true` only when the daemon can serve; the `200`/`503` condition |
| `state` | enum | `OK`, `EXPIRING`, `UNKNOWN`, `QUARANTINED`, `REGRESSED`, `CHALLENGE` (same six states as `keryx status`) |
| `reason` | enum, omitted when empty | `journal_sent`, `journal_possibly_spent`, `chain_unvouched`, `journal_corrupt`, `journal_unreplayable`, `authority_absent`, `authority_unreadable`, `witness_unreadable`, `quarantine_unreadable`, `state_changing`, `lock_unverifiable` |
| `journal_phase` | enum | `none`, `sent`, `answered`, `corrupt`, `unknown` |
| `checked_at` | RFC 3339 timestamp | injected clock, UTC |

No token, refresh token, fingerprint, header, request body or portal body has a field in this
object, and the checker never receives request data. Unknown enum values or a contradictory
`ok:true` (for example `QUARANTINED`) are normalized fail-closed to `503`.

### Healthy vs unhealthy

| Snapshot | `ok` / HTTP | Why |
|---|---|---|
| `OK`, `EXPIRING` | `true` / `200` | credential readable and the refresh path/ticker owns the grant. `EXPIRING` includes an already-expired access token when no journal blocks refresh: `/health` reports daemon/credential ownership and an open refresh path, not upstream reachability |
| `UNKNOWN` `journal_sent` or `journal_possibly_spent` with authority present and an **unexpired** access token | `true` / `200` | the on-disk token still serves; nothing may re-POST |
| `UNKNOWN` `state_changing` (auth.lock held) with a readable authority, no matching quarantine and an **unexpired** access token | `true` / `200` | the serving path reads the authority without `auth.lock`; the token still serves |
| `UNKNOWN` `journal_sent` / `journal_possibly_spent` with an expired token | `false` / `503` | expired and forbidden to refresh |
| `UNKNOWN` `state_changing` with an expired token, unreadable authority or matching/unreadable quarantine | `false` / `503` | no unexpired token can be confirmed servable |
| `UNKNOWN` `authority_absent`, `authority_unreadable`, `witness_unreadable`, `quarantine_unreadable`, `journal_corrupt`, `journal_unreplayable`, `chain_unvouched`, `lock_unverifiable` | `false` / `503` | fail closed; a human or a repair is needed (`chain_unvouched` means login, including when a legacy login left a chainless witness; a validated current-build partial-apply journal is the only chainless repair case and keeps status/health healthy) |
| `QUARANTINED`, `REGRESSED`, `CHALLENGE` | `false` / `503` | not servable even if the access token is unexpired |

### Why `state_changing` is not a false 503

`keryx status` takes a non-blocking shared `flock` on `auth.lock` (read-only, never creating the
file) and reports `UNKNOWN state_changing` if any writer holds the exclusive lock. Calling that
from `/health` during this daemon's own ticker refresh (which holds `auth.lock` for up to the 75 s
POST) would make `/health` answer `503` and make the five-minute timer restart a healthy daemon.

`cred.ReadHealth` uses the stable `ReadStatus` snapshot first. Only when the lock is held
(`state_changing`) does it fall back to the same read-only readiness question the serving path
asks: `cred.Read` parses, `cred.CheckQuarantine` passes, and `expires_at` is in the future. That
check never refreshes, writes, POSTs or creates `auth.lock`. The answer keeps
`state: "UNKNOWN", reason: "state_changing", journal_phase: "unknown"` so the lock is visible, with
`ok: true` while an unexpired token can serve. A peer login or refresh holding the lock is treated
the same way: the proxy can still serve the unexpired token; a second stable read after the writer
finishes reports the full state. Tradeoff: `ReadStatus` itself stays conservative (no own-lock
awareness was added to the flock implementation), and `status` may still briefly say
`state_changing` while `/health` says `200`. During an expired-token 401 refresh the fallback
cannot confirm an unexpired token and `/health` answers `503` until the refresh completes. See
[ADR 0011](../adr/0011-health-and-unit-watchdog.md).

## The five-minute timer and failed `/health`

`keryx-health.timer` fires `OnCalendar=*:0/5` with `Persistent=true` (a missed check runs after
downtime). `keryx-health.service` is a `Type=oneshot` that runs `keryx-healthcheck.sh`:

1. `curl -sS --noproxy '*' --connect-timeout 2 --max-time 5 -w '\n%{http_code}'
   http://127.0.0.1:8686/health` (redirects are not followed). The check is healthy only when the
   exact HTTP status is `200`, the body is one of the proxy's healthy normalized shapes and
   `systemctl --user is-active keryx.service` says `active`. Those shapes are `OK`/`EXPIRING` with
   no `reason` and `journal_phase` `none`, `sent` or `answered`; or `UNKNOWN` with `reason`
   `journal_sent`/`journal_possibly_spent`/`state_changing` and the matching `journal_phase`
   `sent`/`answered`/`unknown`; in all cases `checked_at` must be an RFC 3339 timestamp and `ok`
   must be `true`. Arbitrary reasons, unhealthy or contradictory combinations (for example
   `UNKNOWN chain_unvouched`, `journal_phase:"corrupt"` with `OK`, `ok:false`) and non-timestamp
   `checked_at` values are not healthy. This prevents another local service on 8686, a redirect, a
   plain 200 or a stale listener from hiding a failed keryx unit. On success exit `0`; nothing
   else runs.
2. If a valid keryx health `200` answers while `keryx.service` is not `active`, the script logs
   that a keryx listener already holds the port and exits `1` **without restarting** (and without
   calling `keryx status`). A manual `keryx serve` trial or a leftover process owns the port;
   restarting the managed unit would only hit `EADDRINUSE` and, with `Restart=on-failure`, loop
   every five seconds, with each tick resetting the start-rate limiter. Stop the manual run or fix
   the unit. If you run a manual trial on 8686 anyway, stop `keryx-health.timer` for its duration.
3. On a failed `/health` (non-200 status, redirect, any body other than the closed keryx health
   JSON), run `keryx status --json` and use the service state already read:

| `status --json` exit | Service state | Action |
|---|---|---|
| `0` (`OK`/`EXPIRING`) | `active` | `systemctl --user try-restart keryx.service` |
| `0` (`OK`/`EXPIRING`) | failed/inactive/other | `systemctl --user restart keryx.service` |
| `2` (human required: `UNKNOWN` including `journal_sent`, `journal_possibly_spent`, `chain_unvouched`, `state_changing`, `QUARANTINED`, `REGRESSED`, `CHALLENGE`, absent/unreadable) | any | **no restart**; log the closed `state`/`reason` words; exit `1` |
| anything else (`4`, missing binary, ...) | any | no blind restart; log and exit `1` |

The script logs only closed state words (never the `/health` body, tokens, headers, fingerprints or
any field outside the closed `state`/`reason` enums) and exits non-zero whenever `/health` failed,
even after a successful restart. It never calls `systemctl disable`, `stop`, `mask` or `kill` on
`keryx-health.timer` or `keryx.service`.

**A failed `/health` does not disable the timer that restarts the daemon.** The timer unit has no
`OnFailure=`, `Conflicts=`, `Requires=` or `BindsTo=` coupling; the health service is ordered
`After=keryx.service` but does not require or bind it; systemd keeps a timer active when its oneshot
service fails; and the script never stops or disables the timer. Tests
`TestSystemdHealthUnitsKeepTimerIndependent` and `TestHealthcheckBehavior` pin the unit
relationships and drive the script with fake `curl`/`keryx`/`systemctl` binaries, including
failed-health runs that assert no `disable`/`stop`/`mask` call and no restart on exit 2.

## Exit-2 no restart loop

`keryx.service` has `RestartPreventExitStatus=2` so a credential that needs a human (absent,
unreadable, quarantined, regressed, challenge, corrupt journal, `chain_unvouched`) leaves the unit
failed instead of restarting every five seconds. The timer keeps firing, `/health` keeps saying
`503`, `status --json` says `2`, and the healthcheck logs `status exit 2 ... human action required;
not restarting` without touching the service. A human runs `keryx status` and follows [login.md](login.md); `keryx login`
replaces the grant, `/health` recovers to `200`, and the next timer tick is a no-op.

## Keeping the old `ss`-based watchdog for 24 h past the swap

The old `ss`-based Hermes watchdog stays **enabled and unchanged for 24 hours after the cutover**
(PLAN.md §10 step 4). A wrong `/health`, a bug in this script, or a restart path that fails closed
must not remove the independent thing that notices a closed port. Do not disable, edit or remove
the old watchdog in the same step that enables these units; remove it only after 24 hours of green
checks, and only by a human. This PR ships the repo artifacts and does not touch either host
watchdog.

## Rollback

- **Before enabling:** nothing changed; leave the units disabled.
- **Units enabled, before the first refresh rotation:** stopping only the timer or daemon is not
  enough: an in-flight `keryx-health.service` oneshot can still observe status exit 0 and issue an
  explicit restart after the operator stops the daemon, and stopped-but-enabled units start again
  when the user manager restarts (next login or reboot). Disable both units, then stop in this
  order:
  `systemctl --user disable keryx-health.timer keryx.service`, then
  `systemctl --user stop keryx-health.timer keryx-health.service keryx.service`. Wait for
  `systemctl --user list-jobs` to empty and verify `systemctl --user is-active` reports
  `keryx.service` and `keryx-health.service` inactive (and the timer inactive), and
  `systemctl --user is-enabled` reports `keryx.service` and `keryx-health.timer` disabled
  (stopping the health service terminates its check; stopping the daemon releases `auth.lock`).
  Re-check that no new refresh landed (`keryx status --json` / authority epoch and journal
  unchanged) before allowing Hermes to resume on 8645, because the old Hermes proxy can still be
  started on 8645 while the refresh token is unspent. Keep the old `ss` watchdog running during
  this window.
- **After the first rotation:** stopping `keryx.service` does not make Hermes's credential usable
  again (Hermes's refresh token is spent); the real recovery is `keryx login` and starting
  `keryx.service` again. `/health` and `status` remain read-only, so they are safe to run at any
  point during recovery.
- Do not restore `auth.json.bak`; it is an older, spent token (see [login.md](login.md) and
  [credential.md](../subsystems/credential.md)).

## Verification commands

```sh
make unit-check                     # staged systemd-analyze verify on all three units
go test ./cmd/keryx -run 'TestSystemd|TestHealthcheck' -v
go test ./internal/cred -run TestReadHealth -v
go test ./internal/proxy -run TestHealth -v
go test ./cmd/keryx -run TestServeHealth -v
```
