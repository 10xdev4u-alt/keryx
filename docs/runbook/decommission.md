# Decommission Hermes — #21 (after 30 clean days on keryx)

Status: **DRAFT for human execution.** Drafted 2026-12-26 against `main` @ `fccddce` (PR #72) and
reviewed against `5a71430` (PR #74). Nothing here has been run on the host. Commands are derived from
`PLAN.md` §10 step 6, `docs/runbook/unit.md`, `docs/runbook/login.md`, `internal/cred/login.go`,
`cmd/keryx/serve.go` and `cmd/keryx/status.go`. Items the repository cannot prove are marked
**verify on host**. Every live step is a human step.

**Run every code block in `bash`** (the blocks use `local`/arrays/`PIPESTATUS`/process substitution,
which `sh`/`dash`/`zsh`/`fish` do not all support). Keep `$W`, `$STATE` and any helper variables in
the same transcript shell; blocks marked self-contained use none of them.

Related: [cutover.md](cutover.md) (#18–#20), [unit.md](unit.md), [login.md](login.md),
[PLAN.md §10](../plan/PLAN.md), [REPORT.md](../plan/REPORT.md). Issue: #21.

---

## 0. Read first: `~/.hermes` is also keryx's authority directory

`PLAN.md` §10 step 6 and #21 say to remove `~/.hermes` (239 MB). That directory holds two different
things:

1. **Hermes's install** (the ~239 MB: launcher, Python packages, etc. — **verify on host** with
   `du -sh ~/.hermes/*`), plus Hermes leftovers such as `~/.hermes/shared/nous_auth.json` (the stale
   mirror; keryx never reads or writes it).
2. **keryx's authority files**, hard-coded inside `~/.hermes`:
   - `~/.hermes/auth.json` → `providers.nous` — the credential keryx serves
     (`cmd/keryx/serve.go:187`, `cmd/keryx/login.go:83`, `cmd/keryx/status.go:54`). There is **no
     flag or environment variable** to move this path.
   - `~/.hermes/auth.lock` — the flock file shared with Hermes (`internal/cred/lock*.go`).
   - `~/.hermes/auth.json.bak` — previous valid authority (older, spent token; forensics only).
3. The unit's sandbox whitelists `%h/.hermes` and `%h/.local/state/keryx`
   (`contrib/systemd/keryx.service:33`); both directories must exist before `keryx.service` starts.
   `keryx login` creates both `0700` if missing (`internal/cred/login.go:352`, `:456`).

So `rm -rf ~/.hermes` **also deletes the live credential**. keryx is not broken by that — it reports
`UNKNOWN authority_absent` (exit 2) and `serve` exits 2 at boot with "run `keryx login`"
(`cmd/keryx/serve.go:265-273`), and `keryx login` rebuilds `~/.hermes/auth.json` with no Hermes on
disk. That is exactly what #21 asks to prove. Choose one of these two shapes before starting:

| Option | What is removed | Credential during cleanup | When to choose |
|---|---|---|---|
| **Keep authority** (least disruptive) | Hermes install subtree(s), units, launcher PATH line, watchdog, mirror — everything in `~/.hermes` except `auth.json`, `auth.lock`, `auth.json.bak` | keryx keeps serving; then in a planned window move `auth.json` aside and run `keryx login` to prove re-login | You want no OpenCode outage until the proof step |
| **Remove `~/.hermes` entirely** (literal #21) | All of `~/.hermes`, including auth files | keryx cannot serve until `keryx login` finishes (OpenCode on 8686 has no provider) | You accept a planned maintenance window for the login proof |

Either way, **the login proof itself requires a real `keryx login`** (device-flow approval by the
human, or `--paste` from another machine — [login.md](login.md)). That login mints a new chain; the
previous authority (whichever option) is superseded and must never be restored. **Verify on host**
what OpenCode does while 8686 is down (it will surface connection errors, not fall back to Hermes —
Hermes is stopped/disabled).

**Ordering rule: never delete `auth.json` or `~/.hermes` while `keryx.service` is running.** Stop the
units first (§3.1), confirm no refresh is in flight, then remove the authority (§3.2). This runbook
keeps all `~/.hermes` deletion in §3.2 for that reason.

`credential_pool.nous[0]` is not maintained by keryx — `providers.nous` is the authority (see
[cutover.md](cutover.md) §0.1). Decommission removes the pool row with Hermes; keryx does not need
it.

### 0.1 Other providers in `auth.json`

Normal keryx writes preserve every provider other than `nous` (`internal/cred/write.go`), and
`keryx login` inserts `providers.nous` beside them when `auth.json` stays in place. Both removal
options in this runbook move or delete the whole `auth.json`, so inventory its contents first —
without printing tokens. Run this from the transcript shell; first export the state directory the
unit uses (the same `KERYX_STATE_DIR`/`XDG_STATE_HOME` override as its drop-ins, if any):

```sh
# If the units use paired drop-in overrides, export the same KERYX_STATE_DIR (or XDG_STATE_HOME) first.
export STATE="${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"
jq -r '(.providers // {}) | keys[]' ~/.hermes/auth.json   # provider names only
jq -r 'keys[]' ~/.hermes/auth.json                        # top-level keys (e.g. version, active_provider, credential_pool)
```

- If the only provider is `nous` (and you have no other top-level data to keep), proceed with the
  chosen option.
- If another provider or top-level data exists, make a private full backup and then choose
  explicitly:
  ```sh
  install -d -m 700 "$STATE/forensics"
  BACKUP="$STATE/forensics/auth.json.full-pre-decommission-$(date -u +%Y%m%dT%H%M%SZ)"
  cp -p ~/.hermes/auth.json "$BACKUP"
  jq 'del(.providers.nous) | del(.credential_pool.nous)' "$BACKUP" > "$STATE/forensics/auth.json.other-providers"
  chmod 600 "$BACKUP" "$STATE/forensics/auth.json.other-providers"
  jq -r '(.providers // {}) | keys[]' "$STATE/forensics/auth.json.other-providers"   # confirm nous is gone, others remain
  ```
  - **Preserve (recommended):** use the stripped `auth.json.other-providers` file in §3.2 instead
    of leaving the old authority in place: it keeps the other providers/top-level data and removes
    only the old Nous credential and the stale `credential_pool.nous` row. `keryx login` then
    inserts the new `providers.nous` beside them; status still reports `authority_absent` before
    login because `providers.nous` is absent.
  - **Discard explicitly:** record the decision (provider names only) on #21 and keep the full
    backup for forensics. Never restore the old `providers.nous` credential over the new one.

These commands only read/copy the file; placing the stripped file into `~/.hermes/auth.json`
happens in §3.2 after keryx is stopped, never before.

---

## 1. Entry gate — day 30 checklist (all must be true)

- [ ] **30 consecutive clean days** since #20 (OpenCode served by keryx on 8686; record the date and
      link the 30-day log summary in the #21 record).
- [ ] **24 h overlap done:** the old `ss`-based Hermes watchdog was removed after 24 h of green
      checks (or is removed in §2.2 now; **verify on host** whether it is still enabled anywhere).
- [ ] `keryx.service` and `keryx-health.timer` are **enabled and active**; `hermes-proxy.service` is
      **inactive and disabled** (and no other `hermes*` unit/timer is running).
- [ ] `keryx status --json` exits **0** with `state: "OK"` or `"EXPIRING"` (both healthy; if
      `EXPIRING`, wait for the next ticker rotation — at most 10 minutes — and re-check `OK` for a
      quiescent gate), `journal_phase: "none"`, `witness: "present"`, `witness_epoch == epoch`.
      `/health` returns HTTP 200. (At day 30 keryx has written the authority many times, so a
      present witness is expected here; an absent witness means the wrong state directory.)
- [ ] No unresolved `unknown`/quarantine/regression in the last 30 days; the number of `keryx login`
      events in the first month is within the PLAN §9 budget (≤ 2 otherwise-unexplained forced
      logins; more is a kill criterion, not a cleanup task).
- [ ] **No drill environment exported** in the shell that will run live commands: unset
      `KERYX_DRILL_PAUSE`; unset `KERYX_STATE_DIR`/`XDG_STATE_HOME` too unless the units use paired
      drop-ins (then export the **same** override here). Confirm
      `printf '%s\n' "${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"` prints
      `$HOME/.local/state/keryx` on a default host (or the drop-in path), and export
      `STATE` from it. If the shell and the unit disagree, `keryx status` reads an empty default
      directory and can falsely look healthy.
- [ ] Human has approved a maintenance window for the login proof (OpenCode completion on 8686
      fails while keryx is stopped or has no authority) and is ready to approve a device login.
- [ ] You have somewhere private (`chmod 700`, outside the repo) for the record and any forensic
      copy, and you will not paste tokens or `auth.json` into an issue/PR.

Capture the pre-flight (read-only, private dir). If §2.3/units use a non-default state directory,
export the same `KERYX_STATE_DIR` (or `XDG_STATE_HOME`) in this shell **before** this block:

```sh
umask 077
W="$(mktemp -d "${TMPDIR:-/tmp}/keryx-decommission.XXXXXX")"
export STATE="${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"
date -u +%FT%TZ | tee "$W/preflight.txt"
keryx version | tee -a "$W/preflight.txt"
systemctl --user is-active keryx.service keryx-health.timer hermes-proxy.service | tee -a "$W/preflight.txt"
systemctl --user is-enabled keryx.service keryx-health.timer hermes-proxy.service 2>&1 | tee -a "$W/preflight.txt"
keryx status --json > "$W/status-before.json"; echo "status exit=$?" | tee -a "$W/preflight.txt"
jq -c '{state,reason,authority,epoch,epoch_set,access_expires_at,journal_phase,witness,witness_epoch}' "$W/status-before.json" | tee -a "$W/preflight.txt"
curl -sS --noproxy '*' -i http://127.0.0.1:8686/health | tee -a "$W/preflight.txt"
du -sh ~/.hermes ~/.hermes/* 2>/dev/null | sort -h | tee -a "$W/preflight.txt"
ls -la ~/.hermes "$STATE" | tee -a "$W/preflight.txt"
```

Inventory the Hermes leftovers (**verify on host**; the repo does not name the old watchdog or the
launcher PATH line):

```sh
command -v hermes || true
systemctl --user list-unit-files 'hermes*' --no-pager
systemctl --user list-timers --all --no-pager | grep -Ei 'hermes' || true
ls -la ~/.local/bin | grep -Ei 'hermes|relogin|watchdog' || true
grep -nEi 'hermes' ~/.bashrc ~/.zshrc ~/.profile ~/.bash_profile ~/.config/fish/config.fish 2>/dev/null || true
crontab -l 2>/dev/null | grep -Ei 'hermes' || true
grep -rlsEi '8645|hermes' ~/.config/systemd/user 2>/dev/null | grep -v '/keryx' || true
ls -la ~/.local/share/hermes-prune ~/.local/share/hermes* 2>/dev/null || true
```

Write down every path/unit/line found. Those are the removal list for §2; remove only items you have
identified, and only Hermes-related ones.

---

## 2. What to remove (and what to keep)

Record each item with its size/path in `$W/removed.txt` as you go.

### 2.1 Hermes units and timers

Use **bash arrays** filled with the exact unit/timer/file names you found in the §1 inventory. The
values below are **examples only** — replace them before running. Do not use `<angle-bracket>`
placeholders in shell commands (bash treats them as redirections; a trailing `|| true` can hide
that nothing was disabled).

```sh
# Examples only — replace with the exact names from §1 (never run with placeholders):
HERMES_UNITS=(hermes-proxy.service hermes-proxy-watchdog.timer hermes-proxy-watchdog.service)
HERMES_UNIT_FILES=(
  "$HOME/.config/systemd/user/hermes-proxy.service"
  "$HOME/.config/systemd/user/hermes-proxy-watchdog.timer"
  "$HOME/.config/systemd/user/hermes-proxy-watchdog.service"
)
printf 'units: %s\n' "${HERMES_UNITS[*]}"; printf 'files: %s\n' "${HERMES_UNIT_FILES[*]}"
systemctl --user disable --now "${HERMES_UNITS[@]}"
rm -f "${HERMES_UNIT_FILES[@]}"
systemctl --user daemon-reload
systemctl --user reset-failed "${HERMES_UNITS[@]}" 2>/dev/null || true
```

Expected leftovers can include `hermes-proxy.service`, a watchdog unit/timer, and installed copies
of Hermes scripts under `~/.local/bin`. `keryx.service`, `keryx-health.service`,
`keryx-health.timer`, `~/.local/bin/keryx` and `~/.local/bin/keryx-healthcheck.sh` are **not**
Hermes items — leave them.

### 2.2 Old `ss`-based watchdog

Remove the unit/script/cron entry you identified in §1 if it is still present (PLAN §10 step 4 only
permits this after 24 h of green checks; that is long past at day 30). Delete the unit file(s), the
script under `~/.local/bin` or wherever `grep` found it, and any logrotate/timer/cron entry; then
`systemctl --user daemon-reload`. Do not delete anything whose purpose you have not identified.

### 2.3 Launcher PATH entry and `hermes` launcher

- Remove the PATH line(s) that add the Hermes launcher directory (from the file(s) `grep` found in
  §1). Edit the shell rc file; do not rewrite it. Keep any `~/.local/bin` PATH entry — keryx's binary
  and healthcheck script live there.
- Remove Hermes launcher scripts/symlinks found under `~/.local/bin` (for example a `hermes` or
  `nous-relogin` script — **verify on host**). Do not remove `keryx` or `keryx-healthcheck.sh`.
- Open a new shell and confirm `command -v hermes` prints nothing.

### 2.4 `~/.hermes` — Hermes install vs keryx authority

**Do not delete `auth.json`, `auth.lock`, `auth.json.bak` or the `~/.hermes` directory while
`keryx.service` is running.** Stop the units first (§3.1), confirm no refresh is in flight, and only
then remove the live authority in §3.2. In this section:

- **Option "Keep authority":** removing the Hermes install subdirectories while keeping the keryx
  auth files is safe with keryx running; defer it to the maintenance window if you prefer.
- **Option "Remove `~/.hermes` entirely":** do **not** remove anything yet — the entire removal
  happens in §3.2 after keryx is stopped. There is no `rm -rf ~/.hermes` in this section.

Inspect before deleting; the layout is host state, not repo state:

```sh
du -sh ~/.hermes ~/.hermes/* 2>/dev/null | sort -h
ls -la ~/.hermes
```

keryx's own files there are only: `auth.json`, `auth.lock`, `auth.json.bak` (and possibly a
`.keryx-*` temp from a killed writer — `internal/cred/temp.go`; a stale one owned by a dead process
is swept by the next write, do not remove a live one). Everything else in `~/.hermes` is Hermes's and
is the 239 MB to remove.

- **Option "Keep authority":** remove the Hermes install entries/directories (and
  `~/.hermes/shared`, the stale mirror) while keeping `~/.hermes` itself, `auth.json`, `auth.lock`
  and `auth.json.bak`. Example shape (adjust to what `ls` shows; this is not a command to run
  blind):
  ```sh
  # Verify the names first; only then:
  rm -rf ~/.hermes/hermes-agent ~/.hermes/shared ...   # the Hermes install paths you listed
  ```
- **Option "Remove `~/.hermes` entirely":** record the planned command and wait for §3.1/§3.2:
  setup is `du -sh ~/.hermes` for the record; `rm -rf ~/.hermes` is executed in §3.2 after the
  units are disabled, stopped and drained. `~/.hermes` must then be recreated by `keryx login` before
  `keryx.service` can start (both the authority path and the unit's `ReadWritePaths=%h/.hermes` need
  the directory).

After the removal (here for Option "Keep authority", or in §3.2 for Option "Remove entirely"),
confirm size reclaimed and leftovers:

```sh
du -sh ~/.hermes 2>/dev/null || echo "~/.hermes absent"
ls -la ~/.hermes 2>/dev/null || true
```

### 2.5 Other Hermes leftovers (**verify on host**)

- `~/.local/share/hermes-prune/` (REPORT §1 calls its `README.txt` the `uv pip install` recovery
  recipe) — Hermes-related; remove at decommission or archive it first if the human wants a reinstall
  escape hatch. Decide and record.
- Any Hermes cache, log, or `nous-relogin` script found in §1. Remove only what you identified.
- OpenCode: no Hermes-related config should remain. The provider `baseURL` is already 8686
  (`http://127.0.0.1:8686/v1`); **verify on host** there is no Hermes provider entry/plugin left in
  the OpenCode config. Removing it is optional; keryx ignores the client `Authorization` header.

### 2.6 What must NOT be removed

| Keep | Why |
|---|---|
| `~/.local/bin/keryx`, `~/.local/bin/keryx-healthcheck.sh` | the daemon and the watchdog script |
| `~/.config/systemd/user/keryx.service`, `keryx-health.service`, `keryx-health.timer` | the managed daemon + 5-minute timer |
| `~/.local/state/keryx/` (whole directory; `$STATE` if overridden) | `credential-epoch` witness, `refresh-inflight.json`, `credential-quarantine.json`, `owner.lock` |
| `~/.hermes/auth.json`, `~/.hermes/auth.lock` (if Option "Keep authority") | the authority and its lock; hard-coded path |
| `~/.hermes/auth.json.bak` | forensic evidence of the pre-login credential; never restore it. May be deleted deliberately after the new login has survived one refresh |

Leftover state/locks — check these under your resolved state directory `$STATE` (default
`~/.local/state/keryx`):

- `$STATE/refresh-inflight.json` **must not exist** at decommission time. If it does,
  do not delete it: it is the record that forbids a re-POST. Stop and follow `login.md` /
  `credential.md` (a `sent` journal means wait until the access token expires before any login; an
  answered `possibly_spent` journal means login after expiry or when ready).
- `$STATE/credential-quarantine.json`: should not exist after a healthy 30 days. A
  successful `keryx login` removes it; if removal fails, move it aside as `login.md` §After it
  succeeds shows. Do not delete it before stopping the daemon.
- `$STATE/owner.lock` and `~/.hermes/auth.lock`: lock files, never unlinked by design
  (`internal/owner/owner.go:35-38`). Leave them. `owner.lock` with the daemon stopped is a stale pid
  line, not an owner; the next start takes the flock and rewrites it.
- `~/.hermes/.keryx-*` temp files: only after stopping keryx, and only if the daemon is confirmed
  stopped (the next write sweeps provably-dead temps; removing a live temp could corrupt a refresh).

---

## 3. Prove `keryx login` restores the credential with no Hermes on disk

This is the acceptance test for #21. It needs human approval of a real device login, so schedule it.
Order: §2.1–§2.3 and §2.5 (units, watchdog, launcher, leftovers) plus Option "Keep authority"'s
install-file cleanup can be done beforehand. Then run §3.1 (stop units), followed by §3.2, which
removes the live authority — `rm -rf ~/.hermes` for Option "Remove entirely", or moving `auth.json`
aside for Option "Keep authority". Never delete the live authority before §3.1 completes.

### 3.1 Stop the units in the safe order

Disable before stop so a reboot/login cannot restart them mid-proof, and stop the timer and any
in-flight health oneshot before the daemon (same order as `unit.md` §Rollback):

```sh
systemctl --user disable keryx-health.timer keryx.service
systemctl --user stop keryx-health.timer keryx-health.service keryx.service
systemctl --user list-jobs          # repeat until empty
systemctl --user is-active keryx.service keryx-health.service keryx-health.timer   # all inactive
systemctl --user is-enabled keryx.service keryx-health.timer                       # both disabled
```

Wait for the daemon to exit. A counted refresh can take up to 30 s waiting for `auth.lock` plus 10 s
connection drain plus 75 s to record an answer — worst case 115 s, beyond `TimeoutStopSec=110s`; if
systemd kills it first, the journal still stops the successor from re-posting. Confirm no refresh is
in flight: `ls -l "$STATE/refresh-inflight.json"` → must not exist. If it exists after stop, record
it and follow `login.md` before continuing (a `sent` journal means the token may have been spent;
the login rule for `unknown` is to wait until `access_expires_at` passes).

### 3.2 Remove the old authority deliberately

- **Option "Remove `~/.hermes` entirely":** only now, after §3.1 confirmed the units are inactive,
  `list-jobs` is empty and no journal is in flight:
  ```sh
  rm -rf ~/.hermes   # removes Hermes install + keryx auth.json/auth.lock/auth.json.bak
  # Only if §0.1 preserves other providers (the stripped file has no providers.nous):
  # install -d -m 700 ~/.hermes && install -m 600 "$STATE/forensics/auth.json.other-providers" ~/.hermes/auth.json
  keryx status --json; echo "status exit=$?"   # expect UNKNOWN authority_absent, exit 2
  du -sh ~/.hermes 2>/dev/null || echo "~/.hermes absent"
  ```
  `~/.hermes` must be recreated by `keryx login` (or by the optional stripped-file placement above
  when preserving other providers) before `keryx.service` can start (both the authority path and the
  unit's `ReadWritePaths=%h/.hermes` need the directory). Either way `providers.nous` is absent
  until the new login.
- **Option "Keep authority":** move `auth.json` aside deliberately (the program will not decide
  this for you; do not delete it before the new login has been proven):
  ```sh
  install -d -m 700 "$STATE/forensics"
  mv ~/.hermes/auth.json "$STATE/forensics/auth.json.pre-decommission-$(date -u +%Y%m%dT%H%M%SZ)"
  # Only if §0.1 preserves other providers (the stripped file has no providers.nous):
  # install -m 600 "$STATE/forensics/auth.json.other-providers" ~/.hermes/auth.json
  # auth.lock and auth.json.bak stay in ~/.hermes; never restore the old auth.json over the new one.
  keryx status --json; echo "status exit=$?"    # expect UNKNOWN authority_absent, exit 2
  ```
  The optional stripped file keeps every other provider/top-level field while removing only
  `providers.nous`, so status still reports `authority_absent` and `keryx login` inserts the new
  Nous entry beside them. Never restore the old `providers.nous`.

Confirm the environment is clean before logging in (`KERYX_STATE_DIR`/`XDG_STATE_HOME` unset unless
the units use the matched drop-ins; `KERYX_DRILL_PAUSE` unset). Record `command -v hermes` → empty,
no `hermes*` units, and `ls ~/.hermes` (absent or keryx-files-only) in `$W/proof-no-hermes.txt`.

### 3.3 Run `keryx login` (human approves the device flow)

```sh
date -u +%FT%TZ | tee "$W/login-proof.txt"
keryx login 2>&1 | tee -a "$W/login-proof.txt"; echo "login exit=${PIPESTATUS[0]}" | tee -a "$W/login-proof.txt"
```

- `keryx login` prints `keryx: open <verification_uri_complete>` and `keryx: and enter the code
  <user_code>`, then waits (default timeout 15 m). Approve in any browser. It prints
  `keryx: stored <path> at epoch <N>; the access token expires <RFC3339>` and exits 0.
- `--no-browser` never tries to open a browser; `--paste` stores an answer obtained elsewhere with
  no request from this machine ([login.md](login.md) §No browser at all: `--paste`) — use it if the
  device flow cannot reach the portal. Do not pipe `keryx login --paste` through `tee`: `--paste`
  reads the pasted JSON from stdin. Run it directly, paste, then Ctrl-D. (The `keryx login | tee`
  block above is for the device-flow form.)
- Exit 2 = refused / nothing written (or stored with a witness/quarantine repair pending — the
  message says which; follow `login.md`); exit 4 = misuse; exit 5 = lock held or portal did not
  answer (safe to retry).
- This is a new chain: the witness is replaced for it and the epoch starts at 1 for the new chain
  (`login.md` §No browser at all), or continues only for a chain the witness already names. It
  clears any quarantine. Nothing prints a token.
- With `~/.hermes` absent, the login recreates the directory (`0700`) and `auth.json`; the state
  directory already exists and its witness is rewritten.

### 3.4 Verify the restored credential

```sh
keryx status --json > "$W/status-after-login.json"; echo "status exit=$?" | tee -a "$W/login-proof.txt"
jq -c '{state,reason,authority,epoch,epoch_set,access_expires_at,journal_phase,witness,witness_epoch,scope_ok}' "$W/status-after-login.json" | tee -a "$W/login-proof.txt"
ls -la ~/.hermes "$STATE" | tee -a "$W/login-proof.txt"
```

Expected: `status` exit 0; `authority: present`; `state: OK` or `EXPIRING`; `witness: present`;
`witness_epoch == epoch`; `journal_phase: none`; `scope_ok: true`. Then start the units and verify
serving end to end:

```sh
systemctl --user enable --now keryx.service keryx-health.timer
sleep 2
systemctl --user is-active keryx.service keryx-health.timer
journalctl --user -u keryx.service -n 20 --no-pager        # expect "serving http://127.0.0.1:8686 -> https://inference-api.nousresearch.com"
curl -sS --noproxy '*' -i http://127.0.0.1:8686/health   # expect HTTP 200, ok:true
systemctl --user start keryx-health.service; echo "healthcheck exit=$?"
journalctl --user -u keryx-health.service -n 10 --no-pager
```

> Opening a browser in the interactive login does not change the unit story: the unit sees
> `ExecStart=%h/.local/bin/keryx serve` and its drop-in environment only. The login and the daemon
> must resolve the same state directory — both default to `~/.local/state/keryx`, or both use the
> same drop-in override.

One real completion on the restored credential (model id from `/v1/models`; never paste the SSE or
completion body into the record beyond a status/summary):

```sh
curl -sS --noproxy '*' -o "$W/models.json" -w 'models HTTP %{http_code}\n' http://127.0.0.1:8686/v1/models
MODEL='<model-id-from-models.json>'
curl -sS --noproxy '*' -o "$W/completion.json" -w 'completion HTTP %{http_code}\n' \
  http://127.0.0.1:8686/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"'"$MODEL"'","messages":[{"role":"user","content":"Reply with the single word OK."}]}'
jq -c '{id, model, finish_reason: .choices[0].finish_reason}' "$W/completion.json"
journalctl --user -u keryx.service -n 10 --no-pager     # expect POST /v1/chat/completions -> 200, N bytes
```

Finally, run one real completion from OpenCode, confirm `journalctl --user -u keryx.service -n 20`
shows `POST /v1/chat/completions -> 200`, `/health` is 200 and `keryx status --json` exits 0. Record
the proof (no tokens, no full auth.json) in `$W/login-proof.txt` and attach it to #21.

Keep the pre-decommission `auth.json` (if you moved it aside) for at least until the new credential
has survived its first ticker rotation (epoch increments once, journal none, `/health` 200). Then
delete it deliberately or leave it in the private forensics directory — never restore it.

---

## 4. Update REPORT.md recovery notes

Issue #21 asks for the report's recovery notes to be updated. `docs/plan/REPORT.md` is the decision
record; propose a short dated addition (do not rewrite history). Suggested text to adapt after the
proof passes, added as a new section after `## 10. What exists after this report` (numbering it 11):

```md
## 11. Decommission record (day 30, <YYYY-MM-DD>)

Hermes was decommissioned on <date> after 30 clean days on keryx (#21). Removed: <hermes* units>,
the old `ss` watchdog (<paths>), the launcher PATH line in <rc file>, `~/.local/share/hermes-prune`,
and <what was removed from ~/.hermes — total <N> MB>. Kept: `~/.hermes/auth.json` (keryx authority;
<kept | recreated by login>), `~/.hermes/auth.lock`, `~/.local/state/keryx/` (witness, journal,
quarantine, owner.lock), `~/.local/bin/keryx`, `~/.local/bin/keryx-healthcheck.sh` and the three
keryx units.

Recovery without Hermes: `keryx login` (device flow, or `--paste` with no browser) stores a new
credential at `~/.hermes/auth.json` and recreates `~/.hermes` (0700) if absent. Proven on <date>
with no Hermes binary, unit or launcher on disk: `keryx login` exited 0 (<device flow | --paste>),
`keryx status --json` exited 0 (`state: OK|EXPIRING`, `witness_epoch == epoch`, `journal_phase:
none`), `/health` returned 200, and one completion through 8686 succeeded (record: <link/commit>).
Never restore `auth.json.bak` or a pre-decommission `auth.json`; the witness refuses them. Follow
`docs/runbook/login.md` for quarantine, unknown journals, unreadable witness or exhausted epoch,
and `docs/runbook/cutover.md` for the unit/healthcheck/rollback rules.
```

Also update:

- Cross-references that would otherwise rot: `README.md` and `docs/runbook/unit.md` already link
  `cutover.md` and `decommission.md` (added in the same docs PR); update
  `docs/runbook/unit.md` §Keeping the old watchdog / Rollback if the old watchdog has now been
  removed on the host, and keep the README table in step if files move.
- If `docs/plan/PLAN.md` is kept as the immutable historical plan (ADR 0008/0011 say it is not
  edited), put the recovery note in `REPORT.md` (as #21 says) and in `docs/runbook/login.md` /
  `decommission.md`, not by rewriting PLAN §10.

---

## 5. Rollback during decommission

- **Before anything is deleted:** stop; nothing changed. Re-enabling `hermes-proxy.service` is not
  a rollback (its credential was superseded at the first keryx rotation); the keryx path is already
  the live one.
- **After Hermes files are deleted but before the new login:** if the authority was preserved
  (Option "Keep authority") keryx can still serve with it — start the units again and defer the
  login proof. If `~/.hermes` was removed entirely or `auth.json` is moved aside, keryx has no
  credential; recovery is `keryx login` (or, if the moved-aside file is intact and the login cannot
  be completed, put it back only if no refresh landed since the move — verify journal absent and
  epoch unchanged; otherwise never restore it).
- **After the new login:** the new credential is the live one. If a problem appears, do not restore
  the old `auth.json` or `.bak`; use `keryx login` again if the new credential is unusable, or fix
  keryx. If you need Hermes back as a reference, it can be reinstalled from
  `~/.local/share/hermes-prune/README.txt` (if you kept it) — **verify on host**; reinstalling is
  not required for keryx recovery.
- **Emergency stop at any point:** `systemctl --user disable keryx-health.timer keryx.service`, then
  `systemctl --user stop keryx-health.timer keryx-health.service keryx.service`; wait for
  `systemctl --user list-jobs` to empty; keep state and journal files for forensics.

---

## 6. Final checklist for #21

- [ ] 30 clean days recorded; 24 h overlap already done.
- [ ] Hermes units/timers removed + `daemon-reload`; `command -v hermes` empty.
- [ ] Old `ss` watchdog unit/script/cron removed.
- [ ] Launcher PATH line(s) removed; `~/.local/bin` Hermes scripts removed; keryx binaries intact.
- [ ] `~/.hermes` Hermes install removed (record MB reclaimed); keryx authority kept or recreated.
- [ ] `~/.local/share/hermes-prune` handled and recorded.
- [ ] `keryx login` proof completed with no Hermes on disk (exit 0, status 0, `/health` 200, one
      completion, OpenCode completion) and attached to #21.
- [ ] `keryx-health.service` exits 0; `keryx-health.timer` active; `keryx.service` active and
      enabled; a post-login ticker rotation observed (epoch increments, journal none, `/health` 200).
- [ ] `REPORT.md` recovery notes updated; README/runbook links remain current (both runbooks are
      already linked).
- [ ] Old `auth.json`/`.bak` handled deliberately (kept for forensics or deleted; never restored).
