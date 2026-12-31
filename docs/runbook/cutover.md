# Cutover runbook — #18 units, #19 cutover gate, #20 OpenCode swap

Status: **DRAFT for human execution.** Drafted 2026-12-26 against `main` @ `fccddce` (PR #72),
reviewed and rebased onto `5a71430` (PR #74, witness-repair docs) and `d491c2d` (PR #76). The
sandbox probe behavior in §2.4 was checked on the author's host (a separate `/home` btrfs mount
needed `ProtectHome=read-only`); no live cutover, real credential, portal, Hermes or OpenCode step
in this file was run by the author. Commands are derived from `docs/runbook/unit.md`,
`scripts/keryx-healthcheck.sh`, `contrib/systemd/`, `cmd/keryx/`, `internal/cred/` and `PLAN.md`
§10. Anything the repository cannot prove is marked **verify on host**. Every live step is a human
step. Nothing here installs, starts, stops or edits anything on the host by itself.

**Run every code block in `bash`** (the helpers use `local`, process substitution, `PIPESTATUS`
and arrays, which `sh`/`dash`/`zsh`/`fish` do not all support). Run the blocks that use `$W`, `$STATE`,
`fp`, `snap_fp` or `MODEL` in the same transcript shell where they were defined, unless a block says
it is self-contained. The §3.4 poll loop uses no transcript variables but, like every `keryx status`
command, needs the same `KERYX_STATE_DIR`/`XDG_STATE_HOME` export as the unit when §2.3 overrides
the state directory; `/health` and `curl` samples are self-contained.

Related: [unit.md](unit.md) (unit facts, `/health` contract, rollback order),
[login.md](login.md) (recovery), [decommission.md](decommission.md) (after 30 clean days),
[PLAN.md §10](../plan/PLAN.md). Issues: #18, #19, #20.

---

## 0. Before anything: two blockers and one sequencing fact

Read this section before touching the host. All three change what "execute #18–#20" means.

### 0.1 Blocker for #19: `credential_pool.nous[0]` is not maintained by keryx (current code)

The #19 gate asks for a hashed fingerprint match across `providers.nous` **and**
`credential_pool.nous[0]`. At `fccddce` no production code in `internal/cred` mentions
`credential_pool`: `Write`/`renderAuthority` rewrites only `providers.nous` and preserves every other
key (`internal/cred/write.go:144-224`), and `internal/cred/write_test.go:54-56` asserts the pool row
is **untouched**. `docs/runbook/drill.md` says the same ("Replay and refresh do not touch it yet").
`docs/subsystems/credential.md:22` now records this correctly; only immutable ADR 0002 line 14 still
says the row is "repaired on every start" (historical — resolve it with a follow-up ADR, or Option A
below).

Consequence: after keryx's first real rotation, `providers.nous` holds the new tokens and
`credential_pool.nous[0]` holds the old ones. The cross-store fingerprint check **will fail** on
current code. Decide before #19:

- **Option A (recommended if the pool row must match):** implement and review a best-effort pool-row
  reseed (re-seed only an existing `credential_pool.nous[0]`, never create the section; update
  `access_token`, `refresh_token`, `expires_at`, `agent_key` and friends from the authority), with
  tests, then run the gate. This is a credential-adjacent change and needs the independent review the
  repo requires.
- **Option B (waive):** the human explicitly amends the #19 acceptance to check only
  `providers.nous` (and records why the stale pool row is harmless once Hermes is disabled and
  whether anything OpenCode reads touches the pool row). **Verify on host** which key OpenCode/Hermes
  actually reads before choosing B.

Do not start the live trial until this is decided in writing on #19.

### 0.2 Blocker for #19 wording: there is no production "force refresh" command

`cred.WhyForce` is reachable only through `keryx drill refresh --drill --portal-url <loopback>`
(`cmd/keryx/drill.go:75-108`), which requires `--drill`, a loopback `--portal-url` and a throwaway
sandbox under the temp dir. It refuses the real portal and refuses the real HOME/state. `serve`
accepts no force flag and no signal other than SIGINT/SIGTERM (`cmd/keryx/serve.go:82-98`).

On the real daemon the only refresh triggers are:

1. **Ticker** (`cmd/keryx/serve.go:579-645`): every 1 minute, refresh when
   `expires_at - now < 10m` (`internal/cred/refresh.go:124`). A fresh 1 h access token is therefore
   rotated between 9 and 10 minutes before expiry — roughly every 50 minutes.
2. **Upstream 401** on a proxied request (`cmd/keryx/serve.go:545-555`). Not operator-triggerable
   without an invalid/expired access token at the upstream; do not hand-edit `auth.json` to fake one
   while Hermes is reading the same file.

So "two consecutive forced refreshes" in #19 can only be executed today as **two consecutive
ticker-driven rotations** observed on 8686, or the scope must be changed (for example a reviewed,
guarded force trigger — not in this codebase). This runbook describes the ticker-driven procedure.
Timing: if the credential is already `EXPIRING` (inside 10 minutes) when the daemon starts, rotation
1 lands within ~1 minute; rotation 2 lands ~50 minutes later. On a fresh token, rotation 1 lands
~50 minutes after login and rotation 2 ~50 minutes after that. Budget up to ~1 h 45 m of wall clock
and plan the trial window accordingly. **Human decision needed on #19.**

### 0.3 Sequencing fact: enabling the units starts the trial

- `systemctl --user enable --now keryx.service keryx-health.timer` starts `keryx serve` on 8686
  immediately. Its ticker can then rotate the real credential within one minute if the token is
  inside the 10-minute window. **That rotation is the commit point.**
- Enabling the timer *without* starting the daemon does not avoid this:
  `scripts/keryx-healthcheck.sh:102-122` runs `keryx status --json` when `/health` fails; on exit 0
  with `keryx.service` inactive it calls `systemctl --user restart keryx.service`, which **starts**
  the daemon at the next 5-minute tick.
- Conversely, a manual `keryx serve` trial on 8686 while the managed unit is inactive makes the
  healthcheck log "keryx listener already holds the port" and exit 1 without restarting
  (`scripts/keryx-healthcheck.sh:81-84`; `unit.md` §The five-minute timer, step 2). If units are
  enabled, use the unit-managed daemon; do not also start a manual one (owner lock gives exit 3).

Therefore Phase A below (§2.1–§2.5: install, verify, sandbox probe) can be done ahead of time, but
`enable --now` is the start of #19, not a harmless pre-step. Decide the trial window first.

---

## 1. Invariants for the whole runbook

- **Single-use rotating refresh token.** The first real rotation moves `providers.nous` to a new
  refresh token. After it there is no rollback to Hermes's old token; the safety net is
  `keryx login` ([login.md](login.md)). Never restore `~/.hermes/auth.json.bak` — it is an older,
  spent token.
- **One writer at a time.** `keryx serve` holds `<state-dir>/owner.lock` for its life; a second
  serve exits 3. Refresh takes `~/.hermes/auth.lock` (shared with Hermes) for up to 30 s wait plus a
  75 s POST. `keryx status`, `/health` and the `watch` renderer never refresh or write.
- **Do not run `hermes auth status`, `hermes auth add`, `hermes setup`, `hermes update` or
  `hermes pm install`** during this runbook (`hermes auth status` can redeem a refresh token).
- **Do not hand-edit `~/.hermes/auth.json`.** Epoch, witness, chain id (`credential_chain`) and the
  Hermes-visible mirror fields (`agent_key`, `obtained_at`, `expires_in`) are written together by
  keryx; a hand edit can trigger `REGRESSED`, `chain_unvouched` or a spent-token re-POST.
- **Do not run drills in the same shell as live commands.** `keryx drill *` refuses a non-sandbox
  anyway, but a leftover `export KERYX_STATE_DIR` / `KERYX_DRILL_PAUSE` would pair the live
  authority with drill state. Before any live command unset drill leftovers
  (`unset KERYX_DRILL_PAUSE`; unset `KERYX_STATE_DIR XDG_STATE_HOME` too unless the paired drop-ins
  in §2.3 deliberately override state — then export the same override in this shell). Confirm the
  resolved state dir with
  `printf '%s\n' "${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"` → must be
  `$HOME/.local/state/keryx` on a default host (or the drop-in path), then set `STATE` from it.
- **The unit does not see your shell environment.** `ExecStart=%h/.local/bin/keryx serve` inherits
  the systemd user manager's environment, not your terminal's. State-dir overrides for the unit are
  drop-ins only (§2.3). If you use a non-default state directory, **export the same
  `KERYX_STATE_DIR` (or `XDG_STATE_HOME`) in your operator shell too** for every `keryx status`,
  `snap_fp` and `ls` command: the shell does not read the unit's `Environment=` drop-in, and a
  mismatch makes `status` read an empty default directory (it can report `OK`/no journal while the
  daemon's real directory holds a quarantine or journal — a false "safe to roll back"). Define
  `export STATE="${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"` and use `$STATE`
  below.
- **`/health` and `status` are read-only** and safe at any time, including mid-refresh. During a
  refresh `status` may briefly report `UNKNOWN state_changing` (exit 2) while `/health` may answer
  `200 UNKNOWN state_changing` — that is expected, not a failure. Wait for the tick to finish; do not
  restart or log in.
- Do not paste tokens, `auth.json`, request headers, completion bodies or SSE bodies into an issue or
  PR. Fingerprints from the `fp` helper below are `sha256:` + the first 16 hex characters of the
  token's SHA-256 — the same `cred.Fingerprint` format the code and drill runbooks use.

---

## 2. Phase A — #18 host unit install, enable, sandbox probe

### 2.1 Repo-side verification (can be done now, before the trial window)

Run from a clean `main` checkout at `fccddce` or later (`git rev-parse --short HEAD`).

```sh
make check          # fmt, vet, tidy, test, race — the reviewer gate
make unit-check     # systemd-analyze verify on the three units, staged HOME
make build
```

Verified inside the docs sandbox clone at `fccddce` on 2026-12-26 (not on the host):
`make unit-check` exited 0 with `systemd 262 (262.1-1-arch)` and `go1.27.3`; the four commands in
`unit.md` §Verification commands (`go test ./cmd/keryx -run 'TestSystemd|TestHealthcheck'`,
`./internal/cred -run TestReadHealth`, `./internal/proxy -run TestHealth`,
`./cmd/keryx -run TestServeHealth`) all passed. `make check` was **not** run by the docs teammate.

### 2.2 Install files (human, on host)

From `unit.md` §Install, enable and verify:

```sh
make build
install -Dm755 dist/keryx ~/.local/bin/keryx
install -Dm755 scripts/keryx-healthcheck.sh ~/.local/bin/keryx-healthcheck.sh
install -Dm644 contrib/systemd/keryx.service        ~/.config/systemd/user/keryx.service
install -Dm644 contrib/systemd/keryx-health.service ~/.config/systemd/user/keryx-health.service
install -Dm644 contrib/systemd/keryx-health.timer   ~/.config/systemd/user/keryx-health.timer
# ReadWritePaths has no "-" prefix: both directories must exist before first start.
# Use 0700 like keryx login does (substitute a non-default state dir if §2.3 sets one).
install -d -m 700 ~/.hermes ~/.local/state/keryx
systemctl --user daemon-reload
# In this transcript shell, set STATE to the directory the unit and shell both use:
export STATE="${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"
```

Do **not** run `enable --now` yet unless you are starting the trial now (§0.3).

Here and below, capture output for the PR record with a script or `tee` into a private directory.
Do not store credential material in the repo. Example:

```sh
umask 077
W="$(mktemp -d "${TMPDIR:-/tmp}/keryx-cutover.XXXXXX")"
exec > >(tee -a "$W/transcript.txt") 2>&1   # optional; review before sharing anything
date -u +%FT%TZ; keryx version; git -C ~/src/keryx rev-parse --short HEAD; systemd-analyze --version | head -1
```

### 2.3 Check for state-dir overrides (default host: none)

The shipped units whitelist `%h/.hermes` and `%h/.local/state/keryx` (`contrib/systemd/keryx.service:33`).
`cred.StateDir` resolves `KERYX_STATE_DIR` → `$XDG_STATE_HOME/keryx` → `~/.local/state/keryx`
(`internal/cred/state.go:22-30`). Check on the host:

```sh
systemctl --user show -p Environment keryx.service keryx-health.service
ls -d ~/.config/systemd/user/keryx.service.d ~/.config/systemd/user/keryx-health.service.d 2>/dev/null
```

If, and only if, a non-default state directory is intended, add the **paired** drop-ins from
`unit.md` §Host prerequisites and state-directory overrides (both services get
`Environment=KERYX_STATE_DIR=...`; only `keryx.service` gets the matching `ReadWritePaths=...` for
the non-default directory, which must exist), then `systemctl --user daemon-reload`. Never configure
only one of the two services: the healthcheck's `keryx status --json` must read the same
journal/witness/quarantine as the daemon. If `--addr` changed the port, `keryx-health.service` needs
`KERYX_HEALTH_URL`; the shipped unit and script default to `http://127.0.0.1:8686/health`.

If you add drop-ins, **also export the same state-dir variable in this transcript shell** before
running any `keryx status`/`snap_fp`/`ls` command below (for example
`export KERYX_STATE_DIR="$HOME/.local/state/keryx-alt"`), then re-run
`export STATE="${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"`. The unit does not
export its `Environment=` into your terminal; without this, the shell reads the empty default
directory and can falsely report `OK`/no journal while the daemon's real state dir is blocked.

### 2.4 Sandbox verification (human; verify on host)

```sh
systemctl --user show -p ProtectSystem -p ProtectHome -p PrivateTmp keryx.service keryx-health.service
# Expect: ProtectSystem=strict, ProtectHome=read-only and PrivateTmp=yes for both.

# From unit.md §Host prerequisites: an ordinary write outside the two allowed directories
# in the same sandbox MUST fail with a read-only filesystem error, not a startup failure.
# ProtectHome=read-only is required on hosts where /home is a separate mount; systemd-run -p
# does not expand %h, so pass absolute paths. (With a non-default state dir, substitute it
# in ReadWritePaths.)
# Do not change set -e here: this shell is the transcript shell and must survive the probe.
if probe_out=$(systemd-run --user --wait --pipe \
  -p ProtectSystem=strict -p ProtectHome=read-only \
  -p "ReadWritePaths=$HOME/.hermes" -p "ReadWritePaths=$HOME/.local/state/keryx" \
  /bin/sh -c 'touch "$HOME/.keryx-sandbox-probe"' 2>&1); then
  probe_rc=0
else
  probe_rc=$?
fi
printf '%s\n' "$probe_out"
echo "probe exit=$probe_rc"
ls -la "$HOME/.keryx-sandbox-probe" 2>&1 || true   # must be "No such file or directory"
```

The probe **passes** only when `probe_rc` is non-zero, the file does not exist, **and** the output
contains a read-only filesystem error such as `Read-only file system` (or `EROFS`). If the output
says `Failed to set up mount namespacing`, `status=226/NAMESPACE`, `Invalid ReadWritePaths`, or
another unit-start failure, the sandbox did not run at all — that is **not** proof; if the touch
succeeds, sandboxing is not active. In either failure case stop and fix the host
(user namespaces/systemd) before trusting the unit (`unit.md` §Host prerequisites).
`ProtectSystem=strict` alone does not cover a separately mounted `/home` on every host (on this
host `/home` is its own btrfs mount and stayed writable until `ProtectHome=read-only` was added);
the shipped units set both. `PrivateUsers=yes` is not set explicitly by the repo; some systemd
versions only make filesystem namespacing available to user services with it, and newer systemd may
implicitly create a user namespace for `ProtectHome`/`ProtectSystem` in user units — verify the
actual probe output on the host.

Optional positive probe (also in `unit.md`; verify on host): the two allowed directories must be
writable inside the sandbox and `auth.json` readable. Touching a file in each allowed directory and
removing it is harmless; every step is chained with `&&` so any failed write or cleanup fails the
probe (substitute a non-default state dir in `ReadWritePaths` and the positive probe path; keep the
negative probe outside both allowed directories):

```sh
systemd-run --user --wait --pipe \
  -p ProtectSystem=strict -p ProtectHome=read-only \
  -p "ReadWritePaths=$HOME/.hermes" -p "ReadWritePaths=$HOME/.local/state/keryx" \
  /bin/sh -c 'touch "$HOME/.local/state/keryx/.sandbox-probe" && rm "$HOME/.local/state/keryx/.sandbox-probe" && touch "$HOME/.hermes/.keryx-sandbox-probe" && rm "$HOME/.hermes/.keryx-sandbox-probe" && test -r "$HOME/.hermes/auth.json"'
echo "allowed-write probe exit=$?"   # expect 0
```

### 2.5 Record the host's current shape (read-only)

```sh
ss -ltnp 'sport = :8645 or sport = :8686' || ss -ltn 'sport = :8645 or sport = :8686'
systemctl --user list-unit-files 'hermes*' 'keryx*' --no-pager
systemctl --user list-timers --all --no-pager | grep -Ei 'hermes|keryx' || true
systemctl --user is-active hermes-proxy.service keryx.service keryx-health.timer
```

**Verify on host** (the repo does not name these): the exact Hermes proxy unit
(`hermes-proxy.service` per PLAN.md), the old `ss`-based watchdog unit/script and what it does,
any `hermes*` timers, and the OpenCode config path and current provider `baseURL`.

---

## 3. Phase B — #19 cutover gate (trial; first rotation is the commit point)

Run while Hermes still serves 8645 and keryx serves 8686. The gate record (template in §3.7) is
attached to #19 / the PR by the human.

### 3.1 Pre-gate snapshot (read-only)

```sh
date -u +%FT%TZ | tee "$W/status-before.txt"
keryx status --json > "$W/status-before.json"; echo "status exit=$?" | tee -a "$W/status-before.txt"
jq -c '{state,reason,authority,epoch,epoch_set,has_access_token,has_refresh_token,scope_ok,access_expires_at,journal_phase,witness,witness_epoch}' "$W/status-before.json"
ss -ltn 'sport = :8645 or sport = :8686'
systemctl --user is-active hermes-proxy.service keryx.service keryx-health.timer
```

Proceed when `status` exits 0 (`OK` or `EXPIRING`), `journal_phase` is `none`, and 8645 is listening
for Hermes. On a host where keryx has never written the authority — the expected Hermes-era
pre-cutover state — `witness` is `absent` and `epoch_set` is `false` (`epoch: 0`; `chain_present:
false` in `snap_fp`). **That is normal:** the first keryx rotation creates the witness and the chain
marker. Do **not** run `keryx login` just to create a witness; a real login mints a new grant/chain
and can retire the live one. Require `witness: present` (usually `witness_epoch == epoch`) only when
re-running the gate after a keryx write has already happened. If `status` exits 2, do not start the
trial; resolve per `login.md` / `docs/subsystems/ui.md`.

Note `access_expires_at`. If `state` is `EXPIRING`, rotation 1 will happen within ~1 minute of the
daemon starting. If it is `OK`, rotation 1 lands between 9 and 10 minutes before `access_expires_at`.

### 3.2 Fingerprint helper (never prints a token)

`cred.Fingerprint` = `"sha256:" + first 16 hex chars of sha256(token)`
(`internal/cred/refresh.go:843-846`). `jq -j` writes the raw string with no trailing newline.
Run this block and the later recording blocks in the transcript shell (they use `$W`, `$STATE`,
`fp` and `snap_fp` defined there; the §3.4 poll loop needs no transcript variables but does need the
same state-dir export from §2.3).

```sh
fp() { if [ -z "${1:-}" ]; then printf 'MISSING'; else printf 'sha256:%s' "$(printf '%s' "$1" | sha256sum | cut -c1-16)"; fi; }
snap_fp() {  # $1 = output file; prints fingerprints/epoch/expiry only
  local A="$HOME/.hermes/auth.json" k rt at
  for k in .providers.nous ".credential_pool.nous[0]"; do
    rt=$(jq -j "${k}.refresh_token // empty" "$A"); at=$(jq -j "${k}.access_token // empty" "$A")
    printf '%-30s refresh=%s access=%s\n' "$k" "$(fp "$rt")" "$(fp "$at")"
  done | tee "$1"
  jq -c '{active_provider, epoch: .providers.nous.credential_epoch, expires_at: .providers.nous.expires_at,
          scope: .providers.nous.scope, agent_key_matches_access_token: (.providers.nous.agent_key == .providers.nous.access_token),
          chain_present: (.providers.nous.credential_chain != null),
          pool_epoch: (.credential_pool.nous[0].credential_epoch // "absent")}' "$A" | tee -a "$1"
  keryx status --json | jq -c '{state,reason,epoch,epoch_set,access_expires_at,journal_phase,witness,witness_epoch}' | tee -a "$1"
}
command -v jq curl sha256sum
snap_fp "$W/fp-before.txt"
```

This is read-only. Do not print `auth.json` itself. On current code (`fccddce`) the pool row will
not change when keryx rotates (see §0.1); record that honestly rather than working around it.

### 3.3 Start the managed daemon and the timer (this begins the trial)

Only if you have decided §0.1 and §0.2 and accept that the first rotation is the commit point.

```sh
systemctl --user enable --now keryx.service keryx-health.timer
sleep 2
systemctl --user is-active keryx.service keryx-health.timer
ss -ltn 'sport = :8645 or sport = :8686'
journalctl --user -u keryx.service -n 30 --no-pager
curl -sS --noproxy '*' -i http://127.0.0.1:8686/health
keryx status --json > "$W/status-after-start.json"; echo "status exit=$?"
systemctl --user start keryx-health.service; echo "healthcheck exit=$?"
journalctl --user -u keryx-health.service -n 20 --no-pager
```

Expected: `keryx.service` active; log line `keryx: serving http://127.0.0.1:8686 -> https://inference-api.nousresearch.com`;
`/health` is HTTP 200 with the closed JSON object (`ok:true`, `state`, `journal_phase`, `checked_at`);
8645 still listening; `keryx-health.service` exits 0 (it requires HTTP 200, an accepted healthy body
**and** `systemctl --user is-active keryx.service` = `active`). If `keryx.service` is failed, read
`journalctl` and `keryx status --json`: exit 2 (human required) does not restart by design
(`RestartPreventExitStatus=2`); any other exit that reaches systemd restarts every 5 s (including 3
owner/port, 4 misuse, 5 lock contention).

While the trial runs, **quiesce OpenCode traffic to Hermes on 8645** if possible (human: stop using
OpenCode or point it at nothing). The gate needs Hermes *serving* 8645, not carrying traffic. Reason:
keryx and Hermes share `~/.hermes/auth.json`; keryx's ticker (10-minute window) is designed to
rotate before Hermes's own refresh window (120 s), and Hermes is expected to read the file at
refresh time. If Hermes instead re-POSTs a cached old refresh token, the portal answers
`refresh_token_reused` and revokes the chain — a kill-criterion event. **Verify on host / in Hermes
source** how `hermes-proxy` picks up a peer's rotation before sending traffic through it during a
rotation window; when in doubt, keep 8645 idle until the gate is done.

### 3.4 Observe the two consecutive rotations

The ticker logs only failures (`ticker: ...`); a successful rotation is silent on `journalctl`. The
rotation is observed by `keryx status --json` (read-only): `epoch` increments by 1,
`access_expires_at` jumps forward about an hour, `journal_phase` returns to `none`,
`witness_epoch` catches up. `refresh-inflight.json` is normally transient while a POST is in flight;
a crash or failed unlink can leave a `sent`/`answered` journal on disk, so trust `journal_phase:
none` in the gate.

Poll in a second terminal (read-only; it never restarts anything). It uses no transcript `$W`/
helper variables, so it can run in any `bash` terminal — but **that terminal must have the same
state-dir export as the unit** when §2.3 sets a non-default directory (`export KERYX_STATE_DIR=...`
or `export XDG_STATE_HOME=...`); otherwise `keryx status` reads the default directory and may not
match the daemon:

```sh
# If §2.3 uses a non-default state directory, export the same KERYX_STATE_DIR (or XDG_STATE_HOME) here first.
while :; do
  printf '%s ' "$(date -u +%FT%TZ)"
  poll=$(keryx status --json 2>/dev/null); rc=$?
  printf '%s\n' "$poll" | jq -c '{state,reason,epoch,access_expires_at,journal_phase,witness_epoch}' 2>/dev/null || true
  printf '  status_exit=%s\n' "$rc"
  sleep 20
done
```

Rules while polling:

- `UNKNOWN state_changing` (exit 2) during a tick is the shared `auth.lock` held by the refresh; do
  not panic, do not restart, do not log in. It should clear within the 75 s POST bound + lock wait.
- `UNKNOWN journal_sent` / `journal_possibly_spent`: the POST's outcome is unknown. **Never re-run a
  refresh, never re-login before `access_expires_at` passes, never restore `.bak`.** Follow
  `login.md` §When. Capture `keryx status --json`, `journalctl --user -u keryx.service -n 100`, and
  stop the gate.
- `CHALLENGE`, `QUARANTINED`, `REGRESSED`, `chain_unvouched`, `authority_*`, `witness_unreadable`:
  stop the gate; kill-criterion / human decision; see §5 and `login.md`.

When `epoch` first increments, that is **rotation 1** (commit point). Immediately record:

```sh
date -u +%FT%TZ
keryx status --json | tee "$W/status-after-rotation-1.json"
snap_fp "$W/fp-after-rotation-1.txt"
ls -l ~/.hermes/auth.json ~/.hermes/auth.json.bak ~/.hermes/auth.lock "$STATE"
journalctl --user -u keryx.service --since '10 min ago' --no-pager
```

Then keep polling for **rotation 2**: `epoch` increments again by exactly 1 (the second redemption
uses the refresh token rotation 1 wrote). Record `status-after-rotation-2.json` and
`fp-after-rotation-2.txt` the same way. Between rotations, confirm periodically that Hermes is still
serving 8645 (`ss -ltn 'sport = :8645'`; do not point traffic at it if you decided to quiesce it).

What a clean pair looks like (fill in real values):

| Point | epoch | access_expires_at | providers.nous refresh fp | pool[0] refresh fp | pool match? | journal_phase | witness_epoch | status exit |
|---|---|---|---|---|---|---|---|---|
| before | | | | | (current code: n/a) | none | | 0 |
| after rotation 1 | before+1 | ≈ +1 h | F1 (≠ F0) | (current code: F0) | current code: **false** | none | = epoch | 0 |
| after rotation 2 | before+2 | ≈ +1 h | F2 (≠ F1) | (current code: F0) | current code: **false** | none | = epoch | 0 |

If the pool row is supposed to match (Option A in §0.1), rotation 1's row shows `pool[0]` moving to
F1 and rotation 2's to F2, matching `providers.nous` at each point.

### 3.5 One completion on the rotated token

With the epoch at `before+2` and `keryx status --json` exit 0:

```sh
# Model list (forwarded with the rotated token on disk).
curl -sS --noproxy '*' -o "$W/models.json" -w 'models HTTP %{http_code}\n' http://127.0.0.1:8686/v1/models
jq -r '.data[].id' "$W/models.json" | head -20      # pick a model id; verify on host which one is allowed on the free tier
MODEL='<model-id-from-models.json>'

date -u +%FT%TZ | tee "$W/completion.txt"
curl -sS --noproxy '*' -o "$W/completion.json" -w 'completion HTTP %{http_code}\n' \
  http://127.0.0.1:8686/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"'"$MODEL"'","messages":[{"role":"user","content":"Reply with the single word OK."}]}' | tee -a "$W/completion.txt"
jq -c '{id, model, usage, choices: [.choices[]? | {finish_reason, message: {role, content: (.message.content | .[0:80])}}]}' "$W/completion.json" | tee -a "$W/completion.txt"
date -u +%FT%TZ | tee -a "$W/completion.txt"
journalctl --user -u keryx.service -n 10 --no-pager
```

No `Authorization` header is needed from the client: the proxy drops the client's `authorization`
and uses the disk token (`internal/proxy/server.go` header policy; `docs/subsystems/proxy.md` §Headers).
Host must be `127.0.0.1:8686` (the bound port) and no `Origin` header is sent by curl. Expected log
line: `keryx: ... POST /v1/chat/completions -> 200, <n> bytes`. If the client receives 401 and the log
shows `401, refresh: ...` or `401, the credential has no newer token`, the 401 path failed — record
the state and stop/investigate. If the log shows `401, retried once with a rotated token` while the
client received the retried response (normally 200), record it and expect an epoch increment. If the
completion returns 503 `credential_unavailable`, read the log reason and stop (do not retry
blindly).

### 3.6 One SSE stream crossing a refresh

Goal: a streaming completion in flight while the ticker rotates the token in the background. The
ticker checks every minute. Start the stream when remaining time is a little over 10 minutes (state
`OK`, e.g. ~10 m 10 s; if it is already under 10 minutes, `EXPIRING`, that is also fine as long as
the tick has not fired yet) and make the prompt long enough to last across at least one tick
interval — a tick that has just passed, or a daemon started mid-minute, can delay the rotation by
up to a minute. 3.4's polling loop keeps running in the other terminal; you need to see `epoch`
increment between stream start and stream end.

```sh
# 1. Confirm the window: state OK with remaining_s ~605-615 should trigger on the next 1-minute
#    tick (allow for a tick boundary; use a prompt that outlasts a tick interval).
#    EXPIRING means remaining_s < 600 and is also fine if the tick has not fired yet.
keryx status --json | jq -c '{state, epoch, access_expires_at,
  remaining_s: (((.access_expires_at | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) - now) | floor)}'

# 2. Start the stream; record UTC start/end and epoch before/after.
E0=$(keryx status --json | jq -r .epoch)
date -u +%FT%TZ > "$W/sse.txt"; printf 'epoch_before=%s\n' "$E0" >> "$W/sse.txt"
curl -sS --noproxy '*' -N -o "$W/sse.raw" -w 'sse HTTP %{http_code}\n' \
  http://127.0.0.1:8686/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"'"$MODEL"'","stream":true,"messages":[{"role":"user","content":"Count slowly from 1 to 60, one short line per number, then say DONE."}]}' | tee -a "$W/sse.txt"
date -u +%FT%TZ >> "$W/sse.txt"
E1=$(keryx status --json | jq -r .epoch); printf 'epoch_after=%s\n' "$E1" >> "$W/sse.txt"
printf 'data_frames=%s done_frames=%s bytes=%s\n' "$(grep -c '^data:' "$W/sse.raw")" "$(grep -c '^data: *\[DONE\]' "$W/sse.raw")" "$(wc -c < "$W/sse.raw")" | tee -a "$W/sse.txt"
tail -c 200 "$W/sse.raw" | tr '\n' ' '; echo   # private check for [DONE]; never paste into the record
journalctl --user -u keryx.service -n 15 --no-pager
```

While the stream is running (another terminal), you can sample `/health` and `status` to capture the
lock-held state: `/health` should answer `200` with
`{"ok":true,"state":"UNKNOWN","reason":"state_changing","journal_phase":"unknown",...}` if the tick
is holding `auth.lock` and the token on disk is still unexpired; `keryx status --json` may show
`UNKNOWN state_changing` (exit 2) at the same moment. A 503 from `/health` during an expired-token
refresh is expected only when there is no unexpired token to serve.

Pass condition: `sse HTTP 200`, `epoch_after = epoch_before + 1` (the refresh happened while the curl
was open), the stream ended cleanly (if the upstream omitted the terminator, the proxy appends one
`data: [DONE]` frame on a clean EOF per the shim rules), and the log shows
`POST /v1/chat/completions -> 200, <n> bytes`. If the stream finished before the tick, retry before
the next rotation window (~50 minutes later); do not trigger extra refreshes to force it.

### 3.7 Gate record (attach to PR / #19; human)

Write `cutover-gate-<date>.md` and attach it as a PR comment/record. Include:

- Date/time UTC, host, `keryx version`, commit (`fccddce` or later), `systemd-analyze --version`,
  `make check` / `make unit-check` result, sandbox probe result (exit + file absent).
- Preconditions: `status-before.json` selected fields (before the first keryx write, `witness` may
  be `absent` with `epoch_set: false` — see §3.1), 8645/8686 listeners, units state.
- Rotation table from §3.4 (fingerprints only — never tokens), plus `agent_key_matches_access_token:
  true`, `chain_present: true` after the first rotation, `witness_epoch == epoch` after each
  rotation, `journal_phase: none`, `/health` HTTP 200.
- Whether the pool row matched (and which §0.1 option was chosen).
- Completion record: model, HTTP status, response id, finish_reason, log line.
- SSE record: model, stream start/end UTC, `epoch_before`/`epoch_after`, HTTP status, data frame
  count, `[DONE]` count, bytes, `/health` sample during the refresh if captured, log line.
- Anything that failed, was skipped, or is **not tried**; any kill-criterion symptom.

If any required check fails, stop before §4. The credential may or may not be committed depending on
whether a rotation already landed; use §5 carefully.

---

## 4. Phase C — #20 swap: stop Hermes, keryx on 8686, OpenCode → 8686

Do this only after the #19 gate record is attached and accepted. If keryx.service is already
enabled+active from the trial, **do not** start a manual `keryx serve` (owner lock exit 3; manual
listener makes the healthcheck exit 1). If the trial was run as a manual `keryx serve`, stop it and
wait until 8686 is free **before** enabling the units; then start via units and repeat §3.3 checks.
Run steps 1, 4 and 6 in the transcript shell (they use `$W`/`$STATE`).

1. **Confirm keryx is healthy and serving.** `systemctl --user is-active keryx.service
   keryx-health.timer` → active; `curl -sS --noproxy '*' -i http://127.0.0.1:8686/health` → 200;
   `keryx status --json` → exit 0; record into `$W`.
2. **Record OpenCode's current provider config (for rollback only before the first rotation).**
   **Verify on host** the exact OpenCode config path and key; the repo does not document it. Read
   only the provider block; do not copy credential stores into the workspace or PR. Expected change:
   baseURL `http://127.0.0.1:8645/v1` → `http://127.0.0.1:8686/v1` (confirm the existing spelling:
   the proxy only answers `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models`,
   `GET /health`; everything else is 404).
3. **Stop Hermes, change OpenCode, one step with Hermes down** (PLAN.md §10 step 3):
   ```sh
   systemctl --user stop hermes-proxy.service     # verify unit name on host first
   systemctl --user is-active hermes-proxy.service || true   # expect inactive
   ss -ltn 'sport = :8645 or sport = :8686'       # expect only 8686
   ```
   Edit the OpenCode provider baseURL to `http://127.0.0.1:8686/v1`. Keep the rest of the config
   as-is; keryx ignores the client `Authorization` header, so an existing placeholder API key stays
   harmless (**verify on host** that OpenCode sends the request to 8686).
4. **One real completion from OpenCode.** Run a normal completion in OpenCode; verify:
   ```sh
   journalctl --user -u keryx.service -n 20 --no-pager   # expect POST /v1/chat/completions -> 200, N bytes
   curl -sS --noproxy '*' -i http://127.0.0.1:8686/health
   keryx status --json; echo "status exit=$?"
   ```
   No new entry in Hermes logs on 8645; no listener on 8645.
5. **Old watchdog and Hermes unit — verify on host before leaving them alone.**
   - PLAN §10 step 4 wants the old `ss`-based watchdog **enabled and unchanged for 24 h past the
     swap**, while `hermes-proxy.service` is stopped. If that watchdog restarts `hermes-proxy.service`
     when 8645 closes, it will resurrect Hermes with a superseded credential — the one way to get a
     `refresh_token_reused` revocation. Inspect the watchdog script/unit **before** stopping Hermes:
     - If it only reports/alerts, or probes 8686 after a config change the human chooses, leaving it
       enabled is fine as PLAN says.
     - If it restarts Hermes on a closed 8645, do **not** leave both "Hermes stopped" and "watchdog
       enabled" unexamined. Either point the watchdog's check at 8686 or stop/disable the watchdog —
       record the deviation from PLAN §10 step 4 and why on #20.
   - Disable `hermes-proxy.service` (and any other `hermes*` unit) so it does not come back on
     reboot/login: `systemctl --user disable hermes-proxy.service` (verify unit names via
     `systemctl --user list-unit-files 'hermes*'`). Do not remove its unit files until decommission.
6. **Watch the first hour.** OpenCode traffic now flows to keryx. Check after ~5–10 minutes and
   around the next expected ticker rotation (≈50 minutes after the last rotation):
   `keryx status --json` exit 0, `/health` 200, `journalctl --user -u keryx.service -u keryx-health.service --since '15 min ago'`.
   Record the post-swap state in `$W/post-swap.txt` and attach to #20.

### 24-hour overlap (after the swap)

- Keep the old watchdog as decided in step 5, enabled and unchanged, for 24 h. Do not disable, edit
  or remove it in the same step that enabled the keryx units.
- Watch the keryx timer for 24 h:
  ```sh
  systemctl --user list-timers keryx-health.timer --no-pager
  journalctl --user -u keryx-health.service --since '24 hours ago' --no-pager | tail -50
  journalctl --user -u keryx.service --since '24 hours ago' --no-pager | grep -Ei 'ticker:|boot:|shutting|refresh|shutdown' || true
  ```
  Every timer tick should be silent (`exit 0`, no log). A failed `/health` with status exit 0
  produces `requested try-restart/restart ...`; status exit 2 logs `human action required; not
  restarting`.
- After 24 h of green checks, the **human** removes the old `ss` watchdog (unit/script/cron entry —
  **verify on host**; paths are not in the repo). Record the removal on #20/#21.

### 30-day window with Hermes on disk, unit disabled

- Keep `~/.hermes` (239 MB) and the Hermes unit files on disk as a **re-login reference, not a
  fallback client** (PLAN §10 step 5). Its refresh token was superseded by the first keryx rotation;
  starting Hermes against that credential is one way to cause revocation.
- Keep `hermes-proxy.service` (and any other `hermes*` units/watchdogs) disabled and stopped. Do not
  run `hermes auth status`, `hermes auth add`, `hermes setup`, `hermes update`, `hermes pm install`.
- Once a week (or daily), record `keryx status --json` exit code, `/health` HTTP status, and any
  `keryx login` events. Budget in PLAN §9: at most 2 forced logins in the first month that the
  taxonomy cannot explain — above that is a kill criterion, not a retry.
- If keryx needs a new credential during these 30 days, use `keryx login` ([login.md](login.md)) —
  never restart Hermes. If keryx fails in a way you cannot fix, that is a human escalation; the
  fallback is a reviewed fix or a fresh `keryx login`, not Hermes.
- After 30 consecutive clean days, follow [decommission.md](decommission.md) (#21).

---

## 5. Rollback while the units are enabled

### 5.1 Before the first real rotation (token still unspent)

Stopping only the timer or the daemon is not enough: an in-flight `keryx-health.service` oneshot can
observe status exit 0 and issue an explicit restart after you stop the daemon, and stopped-but-
enabled units start again when the user manager restarts (next login/reboot). Disable **both** units
first, then stop in this order (from `unit.md` §Rollback):

```sh
systemctl --user disable keryx-health.timer keryx.service
systemctl --user stop keryx-health.timer keryx-health.service keryx.service
# Wait for jobs to drain, then verify.
systemctl --user list-jobs                       # repeat until empty
systemctl --user is-active keryx.service keryx-health.service keryx-health.timer   # all inactive
systemctl --user is-enabled keryx.service keryx-health.timer                       # both disabled
```

Stopping `keryx-health.service` terminates a running check; stopping `keryx.service` releases
`owner.lock` (SIGTERM exit is 0). A counted refresh can take up to 30 s waiting for `auth.lock` plus
10 s connection drain plus 75 s to record its answer — worst case 115 s, which can exceed
`TimeoutStopSec=110s`; if systemd kills the process first, the journal still stops the successor
from re-posting. Let `list-jobs` drain before judging the directory.

Then prove no rotation landed before letting Hermes serve again (run in the transcript shell; its
`KERYX_STATE_DIR`/`XDG_STATE_HOME`/`STATE` must match the unit's drop-in environment):

```sh
keryx status --json; echo "status exit=$?"        # want exit 0, journal_phase none
ls -l "$STATE/refresh-inflight.json" 2>&1   # must be "No such file or directory"
snap_fp "$W/fp-after-rollback.txt"
```

Compare epoch/fingerprints/expiry with `fp-before.txt`. If epoch is unchanged, journal absent,
token unspent, and no `sent`/`possibly_spent` journal exists → safe to return to Hermes:
`systemctl --user start hermes-proxy.service`, revert the OpenCode baseURL to 8645 (if changed),
keep the old `ss` watchdog running. If a refresh **did** land (epoch incremented or journal exists),
treat it as §5.2: Hermes's old refresh token is spent; do not start Hermes on it.

### 5.2 After the first rotation

- Stopping `keryx.service` does not make Hermes's credential usable again — Hermes's refresh token
  was spent by the keryx rotation. Do not restore `~/.hermes/auth.json.bak` (older, spent) and do
  not try to "put Hermes back" on 8645 with it.
- If `keryx status --json` exits 0 with `journal_phase: none`, the credential is healthy and
  **no login is needed**. Resume with automatic startup and health recovery restored:
  - If §5.1's disable-then-stop order was used, re-enable **both** units and start them:
    `systemctl --user enable --now keryx.service keryx-health.timer`.
  - If only `keryx.service` was stopped while the units stayed enabled, start it and confirm the
    timer is still active:
    `systemctl --user start keryx.service && systemctl --user is-active keryx.service keryx-health.timer`.
  Then confirm `/health` is 200 and `keryx status --json` exits 0. `/health` and `status` remain
  read-only and safe at any point. Run `keryx login` ([login.md](login.md) §When) only when the
  credential itself needs a human — absent/unreadable authority, quarantine, `CHALLENGE`,
  `REGRESSED`, `chain_unvouched`, an unknown state whose access token has expired, or an unreadable
  witness. Re-logging in early is not a harmless retry.
- If you need the daemon stopped while recovering: use the same disable-then-stop order above. If
  OpenCode is pointed at 8686 and keryx is down, the user-visible failure is a closed port; there is
  no safe fallback to Hermes after rotation.

### 5.3 Kill criteria (stop; do not work around)

Any of these: a 428 / browser challenge, a 403 with no `error` and no `x-vercel-mitigated`, the
portal demanding a header keryx cannot supply, `refresh_token_reused` / revoked chain, any re-POST
after an unknown outcome, or two forced logins in the first month the taxonomy cannot explain (PLAN
§11, REPORT §8). Action: disable units in the order above, stop keryx, keep the journal, witness,
quarantine, `auth.json.bak` and `journalctl` output for forensics, do not retry or re-login in a
loop, and escalate to the human decision recorded in REPORT §8.

---

## 6. Quick reference — what lives where

| Thing | Path / unit | Source |
|---|---|---|
| binary, healthcheck script | `~/.local/bin/keryx`, `~/.local/bin/keryx-healthcheck.sh` | `unit.md:11-18` |
| units | `~/.config/systemd/user/keryx.service`, `keryx-health.service`, `keryx-health.timer` | `contrib/systemd/` |
| authority (shared with Hermes) | `~/.hermes/auth.json` → `providers.nous`; lock `~/.hermes/auth.lock`; backup `auth.json.bak` | `internal/cred/write.go`, `docs/subsystems/credential.md` |
| state dir (default = `$STATE` on a default host) | `~/.local/state/keryx/`: `refresh-inflight.json`, `credential-epoch` (witness), `credential-quarantine.json`, `owner.lock` | `internal/cred/state.go`, `internal/owner/owner.go` |
| state-dir override | `KERYX_STATE_DIR` → `$XDG_STATE_HOME/keryx` → default; unit needs paired drop-ins and the operator shell needs the same export | `unit.md` §Host prerequisites |
| healthcheck env | `KERYX_BIN`, `KERYX_HEALTH_URL`, `KERYX_CURL_TIMEOUT` (default 5 s) | `scripts/keryx-healthcheck.sh:31-35` |
| exit codes | `0` ok/clean stop; `2` human required (no restart); `3` owner held / port busy; `4` misuse; `5` lock contended at boot / listener failed (restartable) | `cmd/keryx/serve.go`, `docs/subsystems/serve.md` |
| healthy `/health` | HTTP 200 + `ok:true` + closed enums + unit `active` | `unit.md` §`/health` contract |
| old watchdog | host-only; **verify on host** | `unit.md` §Keeping the old `ss`-based watchdog |

## 7. Open items the human must decide before #19/#20

1. `credential_pool.nous[0]`: implement best-effort reseed (Option A) or amend the #19 gate (Option
   B)? Current code does not update the pool row.
2. "Two forced refreshes": accept two consecutive ticker-driven rotations as the gate (and plan the
   ~1 h 45 m window), or commission a guarded force trigger first?
3. Old `ss` watchdog behavior when 8645 closes: does it restart `hermes-proxy.service`? Resolve
   before stopping Hermes, because PLAN §10 step 4 wants it enabled for 24 h.
4. Exact host names/paths the repo does not contain: OpenCode config path and provider block; Hermes
   proxy unit name; old watchdog unit/script paths; how OpenCode authenticates to the provider.
5. How Hermes `hermes-proxy` treats a peer's rotation of `~/.hermes/auth.json` while it is serving
   8645 (quiesce traffic during rotation windows unless verified).
