#!/usr/bin/env bash
# The mechanical form of docs/runbook/drill.md: issue #10's four kill points, one
# negative case that looks like one of them, the positive control, the refusal
# rows R and R2 (500 and 500after keep the answered possibly-spent journal), and
# the served-daemon row S.
#
# Every row starts from a fake authority — never `~/.hermes/auth.json` — and a
# fresh stub on an ephemeral port, so this spends nothing and touches no real
# credential. It builds the two binaries from the working tree, so it proves the
# tree it runs in and not a stale `dist/`.
#
# Exit 0 means every assertion held. Each line prints the value it checked, which
# is also the transcript to paste into the PR.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

D=$(mktemp -d "${TMPDIR:-/tmp}/keryx-drill-e2e.XXXXXX") || exit 1
export HOME="$D/home"
export KERYX_STATE_DIR="$D/state"
AUTH="$HOME/.hermes/auth.json"
JOURNAL="$KERYX_STATE_DIR/refresh-inflight.json"
SEED_ACCESS="seed-access"
SEED_REFRESH="seed-refresh"

mkdir -p "$HOME/.hermes" "$KERYX_STATE_DIR"
GO=${GO:-go}
"$GO" build -o "$D/keryx" ./cmd/keryx || exit 1
"$GO" build -o "$D/stubd" ./internal/drill/stubd || exit 1

fails=0
ok() { printf 'ok    %s\n' "$*"; }
no() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
check() { # check <label> <want> <got>
  if [ "$2" = "$3" ]; then ok "$1= $3"; else no "$1= $3 (want $2)"; fi
}

stubpid=""
stop_stub() {
  if [ -n "$stubpid" ]; then kill "$stubpid" 2>/dev/null; wait "$stubpid" 2>/dev/null; fi
  stubpid=""
}
start_stub() {
  stop_stub
  : >"$D/stub.json"
  # Port 0: the stub prints the port it got, so a busy 8687 cannot fail the drill.
  "$D/stubd" -addr 127.0.0.1:0 -mode rotate -seed-from "$AUTH" >"$D/stub.json" 2>&1 &
  stubpid=$!
  for _ in $(seq 1 200); do [ -s "$D/stub.json" ] && break; sleep 0.02; done
  PORTAL=$(jq -r .url "$D/stub.json")
}
cleanup() {
  # A signal can arrive while a refresh is paused mid-write: stopping only the
  # stub would leave keryx holding auth.lock and the pause line in the log.
  [ -n "${clientpid:-}" ] && kill "$clientpid" 2>/dev/null
  [ -n "${child:-}" ] && kill -9 "$child" 2>/dev/null
  stop_stub
  rm -rf "$D"
}
trap cleanup EXIT

pristine() {
  mkdir -p "$HOME/.hermes" "$KERYX_STATE_DIR"
  printf '{"providers":{"nous":{"access_token":"%s","refresh_token":"%s","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z"}}}' \
    "$SEED_ACCESS" "$SEED_REFRESH" >"$AUTH"
  rm -rf "$KERYX_STATE_DIR"/* "$HOME/.hermes"/.keryx-* "$HOME/.hermes/auth.json.bak"
  start_stub
}

fp() { jq -r '.providers.nous.refresh_token' "$AUTH" | tr -d '\n' | sha256sum | cut -c1-16 | sed 's/^/sha256:/'; }
access_fp() { jq -r '.providers.nous.access_token' "$AUTH" | tr -d '\n' | sha256sum | cut -c1-16 | sed 's/^/sha256:/'; }
epoch() { jq -r '.providers.nous.credential_epoch // "absent"' "$AUTH"; }
# A missing journal and an unreadable one are different answers; jq's failure on
# a corrupt file used to read as "none", which is the one value a row must not
# confuse with "the journal is there".
phase() {
  [ -e "$JOURNAL" ] || { echo none; return; }
  local out
  if out=$(jq -r '.phase' "$JOURNAL" 2>/dev/null); then echo "$out"; else echo corrupt; fi
}
jstatus() {
  [ -e "$JOURNAL" ] || { echo none; return; }
  local out
  if out=$(jq -r '.status // "none"' "$JOURNAL" 2>/dev/null); then echo "$out"; else echo corrupt; fi
}
posts() { curl -fsS "$PORTAL/drill/state" | jq -r .posts; }
sfield() { curl -fsS "$PORTAL/drill/state" | jq -r ".$1"; }
mode() { curl -fsS "$PORTAL/drill/mode?mode=$1" >/dev/null; }
temps() { ls -a "$HOME/.hermes" | grep -c '^\.keryx-'; }

keryx() { "$D/keryx" "$@"; }

# A drill kills the process that holds auth.lock. The binary is started directly
# in the background, so $! is keryx and `kill -9 $!` releases the flock. Wrapping
# it in another subshell does not: the wrapper dies holding nothing, keryx keeps
# the lock, and every later command in the row exits 5 — which reads as a bug in
# the code rather than in the launch.
start_refresh() { # start_refresh [pause-point]
  local point=${1:-}
  KERYX_DRILL_PAUSE="$point" "$D/keryx" drill refresh --drill --portal-url "$PORTAL" \
    >"$D/run.log" 2>&1 &
  child=$!
}
await_pause() {
  for _ in $(seq 1 300); do grep -q 'drill pause' "$D/run.log" 2>/dev/null && return 0; sleep 0.02; done
  no "no pause line appeared; run.log: $(cat "$D/run.log" 2>/dev/null)"
  return 1
}
# The counter moves when the request arrives, which is before the rotation. A
# row that kills on `posts` alone can therefore kill before the stub rotated and
# prove nothing, so case 2b waits for the fingerprint itself.
await_rotated() {
  for _ in $(seq 1 300); do
    ROTATED=$(sfield refresh_fp)
    if [ -n "$ROTATED" ] && [ "$ROTATED" != "$F0" ]; then return 0; fi
    sleep 0.02
  done
  no "the stub never rotated: refresh_fp is still $F0"
  return 1
}
kill_it() { kill -9 "$child"; wait "$child" 2>/dev/null; }
boot_exit() { keryx drill boot --json >"$D/boot.json" 2>"$D/boot.err"; echo $?; }
serve_addr() { sed -n 's/^keryx: serving http:\/\/\([^ ]*\).*/\1/p' "$1" | head -n1; }
await_serve() { # await_serve <log>
  ADDR=""
  for _ in $(seq 1 300); do
    ADDR=$(serve_addr "$1")
    [ -n "$ADDR" ] && return 0
    sleep 0.02
  done
  no "serve did not print a serving line; $1: $(cat "$1" 2>/dev/null)"
  return 1
}

# ---- the control -------------------------------------------------------------
echo "== C: control, two refreshes against one seeded stub"
pristine
F0=$(fp)
start_refresh
wait "$child"; check "C first exit" 0 $?
check "C after first: epoch" 1 "$(epoch)"
check "C after first: posts" 1 "$(posts)"
check "C after first: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "C after first: access_fp is the stub's" "$(sfield access_fp)" "$(access_fp)"
start_refresh
wait "$child"; check "C second exit" 0 $?
check "C after second: epoch" 2 "$(epoch)"
check "C after second: posts" 2 "$(posts)"
check "C after second: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "C after second: revoked" false "$(sfield revoked)"

# ---- 1 ------------------------------------------------------------------------
echo "== 1: kill before the sent journal"
pristine
F0=$(fp)
start_refresh before-sent-journal
await_pause || true
check "1 at pause: phase" none "$(phase)"
check "1 at pause: posts" 0 "$(posts)"
check "1 at pause: epoch" absent "$(epoch)"
kill_it
check "1 after kill: phase" none "$(phase)"
check "1 after kill: posts" 0 "$(posts)"
check "1 next start (boot, nothing to replay): exit" 0 "$(boot_exit)"
check "1 after boot: posts" 0 "$(posts)"
start_refresh
wait "$child"; check "1 refresh exit" 0 $?
check "1 after refresh: epoch" 1 "$(epoch)"
check "1 after refresh: posts" 1 "$(posts)"
check "1 after refresh: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "1 after refresh: access_fp is the stub's" "$(sfield access_fp)" "$(access_fp)"
check "1 after refresh: journal" none "$(phase)"

# ---- 2a -----------------------------------------------------------------------
echo "== 2a: kill after sent, before the POST (the token is unspent)"
pristine
F0=$(fp)
start_refresh after-sent-journal
await_pause || true
check "2a at pause: phase" sent "$(phase)"
check "2a at pause: posts" 0 "$(posts)"
check "2a at pause: stub still holds F0" "$F0" "$(sfield refresh_fp)"
kill_it
check "2a boot exit (human action)" 2 "$(boot_exit)"
check "2a after boot: posts" 0 "$(posts)"
check "2a after boot: phase" sent "$(phase)"
check "2a after boot: epoch" absent "$(epoch)"
check "2a after boot: fp" "$F0" "$(fp)"
check "2a after boot: revoked" false "$(sfield revoked)"

# ---- 2b -----------------------------------------------------------------------
echo "== 2b: the stub rotated, the answer never arrived"
pristine
F0=$(fp)
mode hang
start_refresh
await_rotated || true
check "2b at kill: posts" 1 "$(posts)"
check "2b at kill: the stub rotated away from F0" true "$([ "$ROTATED" != "$F0" ] && echo true)"
kill_it
check "2b after kill: phase" sent "$(phase)"
check "2b after kill: fp is still F0" "$F0" "$(fp)"
check "2b boot exit (human action)" 2 "$(boot_exit)"
check "2b after boot: posts" 1 "$(posts)"
check "2b after boot: phase" sent "$(phase)"
check "2b after boot: the stub still holds the token no file has" "$ROTATED" "$(sfield refresh_fp)"
check "2b after boot: revoked" false "$(sfield revoked)"

# ---- 3 ------------------------------------------------------------------------
echo "== 3: kill after the answered journal, before the authority write"
pristine
F0=$(fp)
start_refresh after-answered-journal
await_pause || true
check "3 at pause: phase" answered "$(phase)"
check "3 at pause: posts" 1 "$(posts)"
check "3 at pause: epoch" absent "$(epoch)"
check "3 at pause: no .bak yet" no "$([ -e "$AUTH.bak" ] && echo yes || echo no)"
kill_it
check "3 boot exit (replay)" 0 "$(boot_exit)"
check "3 after boot: epoch" 1 "$(epoch)"
check "3 after boot: posts" 1 "$(posts)"
check "3 after boot: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "3 after boot: access_fp is the stub's" "$(sfield access_fp)" "$(access_fp)"
check "3 after boot: journal" none "$(phase)"

# ---- 4 ------------------------------------------------------------------------
echo "== 4: kill mid authority write, after the temp file's fsync"
pristine
F0=$(fp)
start_refresh mid-authority-write
await_pause || true
check "4 at pause: phase" answered "$(phase)"
check "4 at pause: posts" 1 "$(posts)"
check "4 at pause: epoch" absent "$(epoch)"
check "4 at pause: .bak is the pre-drill file" absent "$(jq -r '.providers.nous.credential_epoch // "absent"' "$AUTH.bak" 2>/dev/null || echo missing)"
check "4 at pause: one complete temp beside the authority" 1 "$(temps)"
kill_it
check "4 boot exit (replay)" 0 "$(boot_exit)"
check "4 after boot: epoch" 1 "$(epoch)"
check "4 after boot: posts" 1 "$(posts)"
check "4 after boot: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "4 after boot: access_fp is the stub's" "$(sfield access_fp)" "$(access_fp)"
check "4 after boot: .bak still reads absent" absent "$(jq -r '.providers.nous.credential_epoch // "absent"' "$AUTH.bak" 2>/dev/null || echo missing)"
check "4 after boot: no temp left" 0 "$(temps)"

# ---- R ------------------------------------------------------------------------
echo "== R: a 500 keeps its answered journal and refuses the retry without a POST"
pristine
F0=$(fp)
mode 500
keryx drill refresh --drill --portal-url "$PORTAL" --json >"$D/refusal.json" 2>&1
check "R exit (retryable classification)" 5 $?
check "R after refusal: posts" 1 "$(posts)"
check "R after refusal: epoch" absent "$(epoch)"
check "R after refusal: fp is still F0" "$F0" "$(fp)"
check "R after refusal: journal" answered "$(phase)"
check "R after refusal: journal status" 500 "$(jstatus)"
check "R after refusal: revoked" false "$(sfield revoked)"
check "R boot exit (journaled possibly-spent refusal)" 5 "$(boot_exit)"
check "R boot snapshot journal" answered/500 "$(jq -r .journal "$D/boot.json")"
check "R after boot: posts" 1 "$(posts)"
check "R after boot: journal" answered "$(phase)"
check "R after boot: revoked" false "$(sfield revoked)"
keryx drill refresh --drill --portal-url "$PORTAL" --json >"$D/second.json" 2>&1
check "R second refresh exit" 5 $?
check "R after second refresh: posts" 1 "$(posts)"
check "R after second refresh: journal" answered "$(phase)"
check "R after second refresh: revoked" false "$(sfield revoked)"
# A new login replaces the refresh token; the old journal is stale, not cleared
# by login itself, and the next refresh discards it and refreshes the new grant.
printf '{"access_token":"login-access","refresh_token":"login-refresh","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z"}' \
  | keryx login --paste >"$D/login.log" 2>&1
check "R new login exit" 0 $?
check "R after login: journal still there" answered "$(phase)"
start_stub
keryx drill refresh --drill --portal-url "$PORTAL" --json >"$D/after-login.json" 2>&1
check "R after new login: refresh exit" 0 $?
check "R after new login: posts (fresh stub)" 1 "$(posts)"
check "R after new login: journal" none "$(phase)"
check "R after new login: epoch" 2 "$(epoch)"
check "R after new login: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "R after new login: revoked" false "$(sfield revoked)"

# ---- R2 -----------------------------------------------------------------------
echo "== R2: a 500after spends the token; the kept journal stops the retry revoking it"
pristine
F0=$(fp)
mode 500after
keryx drill refresh --drill --portal-url "$PORTAL" --json >"$D/refusal-after.json" 2>&1
check "R2 exit (retryable classification)" 5 $?
check "R2 after refusal: posts" 1 "$(posts)"
check "R2 after refusal: epoch" absent "$(epoch)"
check "R2 after refusal: fp is still F0" "$F0" "$(fp)"
check "R2 after refusal: journal" answered "$(phase)"
check "R2 after refusal: journal status" 500 "$(jstatus)"
check "R2 after refusal: the stub rotated away from F0" true "$([ "$(sfield refresh_fp)" != "$F0" ] && echo true || echo false)"
check "R2 after refusal: revoked" false "$(sfield revoked)"
check "R2 boot exit (journaled possibly-spent refusal)" 5 "$(boot_exit)"
check "R2 boot snapshot journal" answered/500 "$(jq -r .journal "$D/boot.json")"
check "R2 after boot: posts" 1 "$(posts)"
check "R2 after boot: journal" answered "$(phase)"
check "R2 after boot: revoked" false "$(sfield revoked)"
keryx drill refresh --drill --portal-url "$PORTAL" --json >"$D/second-after.json" 2>&1
check "R2 second refresh exit" 5 $?
check "R2 after second refresh: posts" 1 "$(posts)"
check "R2 after second refresh: journal" answered "$(phase)"
check "R2 after second refresh: revoked" false "$(sfield revoked)"
printf '{"access_token":"login-access","refresh_token":"login-refresh","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z"}' \
  | keryx login --paste >"$D/login.log" 2>&1
check "R2 new login exit" 0 $?
check "R2 after login: journal still there" answered "$(phase)"
start_stub
keryx drill refresh --drill --portal-url "$PORTAL" --json >"$D/after-login.json" 2>&1
check "R2 after new login: refresh exit" 0 $?
check "R2 after new login: posts (fresh stub)" 1 "$(posts)"
check "R2 after new login: journal" none "$(phase)"
check "R2 after new login: epoch" 2 "$(epoch)"
check "R2 after new login: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "R2 after new login: revoked" false "$(sfield revoked)"

# ---- S ------------------------------------------------------------------------
echo "== S: serve --drill stops during an in-flight refresh; the successor resolves the journal"
pristine
F0=$(fp)
# The stub was seeded from the authority; make the authority present a stale
# bearer so the first proxied request earns 401 and drives one refresh.
jq '.providers.nous.access_token = "stale-access"' "$AUTH" >"$AUTH.tmp" && mv "$AUTH.tmp" "$AUTH"
chmod 600 "$AUTH"
KERYX_DRILL_PAUSE=after-answered-journal "$D/keryx" serve --addr 127.0.0.1:0 \
  --drill --portal-url "$PORTAL" >"$D/serve.log" 2>&1 &
child=$!
await_serve "$D/serve.log" || true
SERVE_ADDR=$ADDR
curl -sS --max-time 15 "http://$SERVE_ADDR/v1/models" >"$D/serve-client.out" 2>"$D/serve-client.err" &
clientpid=$!
for _ in $(seq 1 600); do grep -q 'drill pause' "$D/serve.log" 2>/dev/null && break; sleep 0.02; done
check "S at pause: pause line" true "$(grep -q 'drill pause' "$D/serve.log" && echo true || echo false)"
check "S at pause: phase" answered "$(phase)"
check "S at pause: posts" 1 "$(posts)"
check "S at pause: the stub forwarded the refused request" 1 "$(sfield upstream)"
check "S at pause: the stub rotated away from F0" true "$([ "$(sfield refresh_fp)" != "$F0" ] && echo true || echo false)"
check "S at pause: authority fp is still F0" "$F0" "$(fp)"
check "S at pause: epoch" absent "$(epoch)"
# Stop the daemon while the refresh is in flight at the answered journal: the
# journal is the only durable record of the rotated token.
kill_it
wait "$clientpid" 2>/dev/null || true
clientpid=""
check "S after stop: phase" answered "$(phase)"
check "S after stop: posts" 1 "$(posts)"
check "S after stop: epoch" absent "$(epoch)"
# The successor serve replays the journal before it listens. No second POST.
"$D/keryx" serve --addr 127.0.0.1:0 --drill --portal-url "$PORTAL" >"$D/serve-successor.log" 2>&1 &
child=$!
await_serve "$D/serve-successor.log" || true
SERVE2_ADDR=$ADDR
check "S successor: boot log resolved the journal" true "$(grep -q 'boot: journal resolved as refreshed' "$D/serve-successor.log" && echo true || echo false)"
check "S successor: epoch" 1 "$(epoch)"
check "S successor: posts" 1 "$(posts)"
check "S successor: fp is the stub's" "$(sfield refresh_fp)" "$(fp)"
check "S successor: access_fp is the stub's" "$(sfield access_fp)" "$(access_fp)"
check "S successor: journal" none "$(phase)"
check "S successor: revoked" false "$(sfield revoked)"
SUCCESSOR_BODY=$(curl -fsS --max-time 5 "http://$SERVE2_ADDR/v1/models")
check "S successor: forwards to the stub with the rotated token" true "$(printf '%s' "$SUCCESSOR_BODY" | jq -r '.data[0].id == "drill-model"')"
check "S successor: the stub saw the forwarded request" 2 "$(sfield upstream)"
kill -TERM "$child"
wait "$child"
check "S successor: graceful stop exit" 0 $?
child=""

echo
if [ "$fails" -eq 0 ]; then
  echo "all rows green"
  exit 0
fi
echo "$fails assertion(s) failed"
exit 1
