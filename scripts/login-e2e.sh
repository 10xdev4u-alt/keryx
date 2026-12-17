#!/usr/bin/env bash
# The mechanical form of docs/runbook/login.md: the device flow against the stub,
# the --paste path that sends no request at all, and the refusals that stop a
# login from writing an authority it was not asked to write.
#
# Every row runs in a throwaway sandbox — HOME and KERYX_STATE_DIR under one
# mktemp -d — and the device row talks to a loopback stub, so this mints nothing
# and spends nothing. It builds the binaries from the working tree, so the row
# proves the tree it runs in rather than a stale dist/.
#
# Exit 0 means every assertion held. Each line prints the value it checked, which
# is also the transcript to paste into the PR.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

D=$(mktemp -d "${TMPDIR:-/tmp}/keryx-login-e2e.XXXXXX") || exit 1
export HOME="$D/home"
export KERYX_STATE_DIR="$D/state"
AUTH="$HOME/.hermes/auth.json"
mkdir -p "$HOME/.hermes" "$KERYX_STATE_DIR"
GO=${GO:-go}
"$GO" build -o "$D/keryx" ./cmd/keryx || exit 1
"$GO" build -o "$D/stubd" ./internal/drill/stubd || exit 1

fails=0
ok() { printf 'ok    %s\n' "$*"; }
no() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
check() {
  if [ "$2" = "$3" ]; then ok "$1: $3"; else no "$1: got $2, want $3"; fi
}

cleanup() {
  [ -n "${stubpid:-}" ] && kill "$stubpid" 2>/dev/null
  rm -rf "$D"
}
trap cleanup EXIT

start_stub() {
  : >"$D/stub.json"
  # Port 0, so a busy default port cannot fail the script.
  "$D/stubd" -addr 127.0.0.1:0 >"$D/stub.json" 2>&1 &
  stubpid=$!
  for _ in $(seq 1 200); do [ -s "$D/stub.json" ] && break; sleep 0.02; done
  PORTAL=$(jq -r .url "$D/stub.json")
}

fp() { jq -r '.providers.nous.access_token' "$AUTH" | tr -d '\n' | sha256sum | cut -c1-16 | sed 's/^/sha256:/'; }
state_field() { curl -fsS "$PORTAL/drill/state" | jq -r ".$1"; }
nous() { jq -r ".providers.nous.$1" "$AUTH"; }

# One row: the device flow. The stub answers the first poll `authorization_pending`
# and the second with a grant, which is the state a real approval spends time in.
start_stub
# The portal is named by the unspecified address, which reaches the same listener
# and is not one http.ProxyFromEnvironment exempts. A dead proxy in the
# environment must be ignored by a drill: its stub is on this machine, and the
# token must never travel to a hop nobody chose.
PORTAL_ANY=${PORTAL/127.0.0.1/0.0.0.0}
OUT=$(HTTP_PROXY=http://127.0.0.1:1 http_proxy=http://127.0.0.1:1 NO_PROXY= no_proxy= \
  "$D/keryx" login --drill --portal-url "$PORTAL_ANY" --no-browser --timeout 30s 2>&1)
code=$?
check "device: exit" "$code" "0"
check "device: stored the portal's access token" "$(fp)" "$(state_field access_fp)"
check "device: agent_key mirrors the access token" "$(jq -r '.providers.nous | (.agent_key == .access_token)' "$AUTH")" "true"
check "device: epoch is the first" "$(nous credential_epoch)" "1"
# One code request and two polls: the counter the paste row relies on covers
# both OAuth endpoints, not just /token.
check "device: the stub saw the code request and both polls" "$(state_field posts)" "3"
case "$OUT" in
  *DRILL-CODE*) ok "device: printed the human code" ;;
  *) no "device: the output does not carry the user code" ;;
esac
case "$OUT" in
  *"$(nous access_token)"*) no "device: the output leaked the access token" ;;
  *) ok "device: no token in the output" ;;
esac

# One row: --paste sends no request at all. The stub is running, the portal URL
# points at it, and the POST counter must not move — it counts both the code
# request and the token POST, so a paste that asked for a code is caught. A fresh
# JWT with an exp: the store must take the expiry from the token, not invent one.
rm -f "$AUTH" "$AUTH.bak"
POSTS_BEFORE=$(state_field posts)
EXP=$(( $(date +%s) + 3600 ))
JWTHEAD=$(printf '{"alg":"none","typ":"JWT"}' | base64 -w0 | tr '+/' '-_' | tr -d '=')
JWTPAY=$(printf '{"exp":%d,"scope":"inference:invoke"}' "$EXP" | base64 -w0 | tr '+/' '-_' | tr -d '=')
JWT="$JWTHEAD.$JWTPAY."
OUT=$(printf '{"access_token":"%s","refresh_token":"pasted-refresh","token_type":"Bearer","scope":"inference:invoke"}' "$JWT" \
  | "$D/keryx" login --drill --portal-url "$PORTAL" --paste 2>&1)
code=$?
check "paste: exit" "$code" "0"
check "paste: no request was sent" "$(state_field posts)" "$POSTS_BEFORE"
check "paste: agent_key mirrors the access token" "$(jq -r '.providers.nous | (.agent_key == .access_token)' "$AUTH")" "true"
check "paste: expires_at is the JWT exp" "$(nous expires_at)" "$(date -u -d "@$EXP" +%Y-%m-%dT%H:%M:%SZ)"
check "paste: refresh token stored" "$(nous refresh_token)" "pasted-refresh"

# One row: pasting the file's own token back is not a login. The chain does not
# change, so the store refuses and leaves the authority exactly as it was.
BEFORE=$(sha256sum "$AUTH" | cut -d' ' -f1)
printf '{"access_token":"%s","refresh_token":"pasted-refresh","token_type":"Bearer","scope":"inference:invoke"}' "$JWT" \
  | "$D/keryx" login --paste >/dev/null 2>&1
check "same-token: exit" "$?" "2"
check "same-token: authority untouched" "$(sha256sum "$AUTH" | cut -d' ' -f1)" "$BEFORE"

# One row: a grant with no refresh token cannot be renewed, so it is refused and
# the authority is left exactly as it was.
BEFORE=$(sha256sum "$AUTH" | cut -d' ' -f1)
printf '{"access_token":"opaque","expires_in":3600}' | "$D/keryx" login --paste >/dev/null 2>&1
check "refusal: exit" "$?" "2"
check "refusal: authority untouched" "$(sha256sum "$AUTH" | cut -d' ' -f1)" "$BEFORE"

# One row: a document that exists but carries only another provider is a base,
# not a refusal. The login adds providers.nous at epoch 1 and keeps the rest.
printf '{"version":3,"providers":{"openai":{"access_token":"keep-me"}},"active_provider":"openai"}' >"$AUTH"
rm -f "$AUTH.bak"
OUT=$(printf '{"access_token":"opaque","refresh_token":"inserted-refresh","expires_in":3600}' \
  | "$D/keryx" login --paste 2>&1)
check "no nous yet: exit" "$?" "0"
check "no nous yet: epoch is the first" "$(nous credential_epoch)" "1"
check "no nous yet: the other provider survived" "$(jq -r '.providers.openai.access_token' "$AUTH")" "keep-me"
check "no nous yet: nous is the active provider" "$(jq -r '.active_provider' "$AUTH")" "nous"
check "no nous yet: the grant is stored" "$(nous refresh_token)" "inserted-refresh"

# One row: an unreadable witness stops the login before it writes, because the
# repair is the witness replacement, not the authority.
printf 'not json\n' >"$KERYX_STATE_DIR/credential-epoch"
BEFORE=$(sha256sum "$AUTH" | cut -d' ' -f1)
printf '{"access_token":"new-opaque","refresh_token":"new-refresh","expires_in":3600}' \
  | "$D/keryx" login --paste >/dev/null 2>&1
check "corrupt witness: exit" "$?" "2"
check "corrupt witness: authority untouched" "$(sha256sum "$AUTH" | cut -d' ' -f1)" "$BEFORE"

# One row: the checks between a login and the live authority. A drill without a
# portal, and a plaintext non-loopback portal without --drill, are both misuse.
"$D/keryx" login --drill --paste </dev/null >/dev/null 2>&1
check "misuse: --drill without a portal" "$?" "4"
"$D/keryx" login --portal-url http://portal.example --paste </dev/null >/dev/null 2>&1
check "misuse: plaintext portal without --drill" "$?" "4"
"$D/keryx" login --portal-url https://localhost --paste </dev/null >/dev/null 2>&1
check "misuse: loopback portal without --drill" "$?" "4"
# 127.1 passes the URL check and reaches the dialer, which is where the peer
# predicate lives. This row is the wiring, not the predicate. It needs a resolver
# that reads the shorthand: libc does, Go's own does not, so a pure-Go build
# (CGO_ENABLED=0) answers "no such host" and never gets as far as the dial. That
# is a resolver property, not a login bug, so the row says which it saw.
# NO_PROXY keeps an inherited proxy out of this row: it exists to test local
# resolution, and a public proxy would answer CONNECT instead.
resolved=$(NO_PROXY=127.1 no_proxy=127.1 "$D/keryx" login --portal-url https://127.1:1 --no-browser --timeout 5s 2>&1)
case "$?" in
4) ok "misuse: a portal that resolves to this machine: 4" ;;
5) case "$resolved" in
   *"no such host"*)
     printf 'skip  %s\n' "misuse: a portal that resolves to this machine: this resolver does not read 127.1"
     ;;
   *) no "misuse: a portal that resolves to this machine: got 5, want 4" ;;
   esac ;;
*) no "misuse: a portal that resolves to this machine: got $?, want 4" ;;
esac

if [ "$fails" -ne 0 ]; then
  printf '%d assertion(s) failed\n' "$fails"
  exit 1
fi
echo
echo "all rows green"
