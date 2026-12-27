# Run the crash drill

You are proving one claim: a Keryx process killed at any of four instants leaves a state that the
next start resolves without a second POST to `/api/oauth/token`. Issue #10. The commands are
`cmd/keryx/drill.go`; `make drill` runs every row below and asserts the value in each one, so this
page is the version that tells you what to do when a row is red. Row S also drives the daemon's own
`keryx serve --drill --portal-url "$STUB"` path (#54): it forwards a request through the proxy, lets
the stub's 401 start a refresh, stops the daemon with that refresh in flight, and proves the successor
`serve` resolves the journal before listening.

What the drill cannot prove is the interval between the portal's answer and the durable `answered`
journal. [credential.md](../subsystems/credential.md) states that window and why no file closes it.
A kill inside it loses the rotated token, and the drill has no case for it because no runbook action
can make it correct.

Everything here runs against the stub portal in `internal/drill/` (#34), in one temporary directory
holding a temporary `HOME` and a temporary state directory. **No case touches `portal.nousresearch.com`.**
`AGENTS.md` requires `--drill` and a throwaway state directory for `keryx drill refresh` and manual
stub runs; `keryx drill boot` takes only the throwaway state directory (no `--drill` flag). Both
drill commands write — the journal and, on replay, the authority — so both refuse with exit 4 unless
`KERYX_STATE_DIR` is a directory of its own under the temp dir and `HOME` is inside that directory's
parent ([PLAN.md §7](../plan/PLAN.md)). The root is the parent of `KERYX_STATE_DIR`, not `TMPDIR`:
`TMPDIR=/` contains every home and every authority, so a root read from the environment cannot tell a
sandbox from the real thing. The check on `HOME` is the one that matters most: the right
`KERYX_STATE_DIR` beside the real `HOME` keeps every other refusal green while `refresh` replaces the
live credential with the stub's tokens.

The three facts from [credential.md](../subsystems/credential.md) govern every row: the stored
`access_token` is the inference bearer, refresh tokens are single-use and rotate, and the only copy of
a rotated token after the answer is in memory.

## Before the first case

Build from the main checkout, not from an agent's worktree: a drill proves what `main` does, and a
branch-local binary proves the branch. This page needs #34 merged, because `dist/stubd` comes from
`internal/drill/stubd`.

```sh
cd ~/src/keryx
make build
go build -o dist/stubd ./internal/drill/stubd
```

Create the sandbox. One `mktemp -d` under the system temp directory holds both halves, with `home/`
and `state/` as siblings: the drill root is the parent of `KERYX_STATE_DIR`, and `HOME` must be inside
it. `KERYX_STATE_DIR` names the state directory explicitly so the assertions have one path to read.
Write `${TMPDIR:-/tmp}`, not `/tmp`: the root must be inside the system temp directory, and on macOS
`TMPDIR` is `/var/folders/…`, so a literal `/tmp` makes every command below exit 4.

```sh
DRILL="$(mktemp -d "${TMPDIR:-/tmp}/keryx-drill.XXXXXX")"
export DRILL_HOME="$DRILL/home"
export KERYX_STATE_DIR="$DRILL/state"
mkdir -p "$DRILL_HOME/.hermes" "$KERYX_STATE_DIR"
AUTH="$DRILL_HOME/.hermes/auth.json"
cp ~/.hermes/auth.json "$AUTH"
chmod 600 "$AUTH"
sha256sum ~/.hermes/auth.json > "$DRILL/real-auth.sum"
```

That copy carries a live refresh token, which is the only reason to record the real file's checksum
first: at the end, `sha256sum -c "$DRILL/real-auth.sum"` must still pass. If the checksum changes, you
skipped the sandbox and the section [If a drill touches the real credential](#if-a-drill-touches-the-real-credential)
is now your problem. Never copy `auth.json` into the repository, and use a spare credential if you
have one.

Confirm every run is pinned to the stub. Each command below passes `--portal-url "$STUB"`, and
`stubd` refuses a non-loopback `-addr` unless it is given `-allow-remote`, so the only token endpoint
in reach is the stub's. `keryx drill refresh` also refuses a `--portal-url` that is not loopback, and
both commands refuse a state directory that is not inside a directory of its own under the temp dir,
or a `HOME` outside that same parent, with exit 4 ([PLAN.md §7](../plan/PLAN.md)); every refusal is in
`cmd/keryx/drill.go` and every one is tested.

`keryx serve` takes the same `--drill` and `--portal-url` flags for row S. Without `--drill`,
`--portal-url` is refused with exit 4 before anything is bound, created or claimed — even loopback and
plaintext URLs, and even the compiled-in default. With `--drill`, `--portal-url` is required, must be
a loopback http/https base under the same `cred.ValidatePortalURL` rule as login, and the sandbox
checks above must pass; both the forwarded inference requests and the refresh POST then go to that one
stub. The stub answers `/v1/models`, `/v1/chat/completions`, `/v1/completions` and `/v1/embeddings`
only for the access token it currently holds, and answers `401` for any other bearer, which is what
makes a proxied request drive the refresh path in row S.

A journal whose fingerprint differs from the authority's is exit 4 when it is not exactly one rotation
behind the authority (`journal epoch + 1 == authority epoch`), or when a usable witness names a third
chain: that is a wrong pair of `HOME` and `KERYX_STATE_DIR`, and the message names both fingerprints
and epochs. Without a usable witness the older epoch-behind rule applies. A journal one rotation
behind the authority — the answer was written, only the unlink was lost — is the state replay exists
for, and boot resolves it normally.

Prove the two paths are inside the sandbox before you run anything that writes. `keryx` refuses a
drill whose state directory or `HOME` breaks the rule above with exit 4
([PLAN.md §7](../plan/PLAN.md)); this check proves the same thing without pointing a drill at the real
one to watch it fail.

```sh
case "$KERYX_STATE_DIR" in "$DRILL"/*) echo "state dir inside the sandbox";; *) echo "STOP: state dir outside";; esac
case "$AUTH" in "$DRILL"/*) echo "authority inside the sandbox";; *) echo "STOP: authority outside";; esac
```

Neither line may say `STOP`.

## The stub, and the readers used by every assertion

The stub is a separate process on purpose: the drill kills the client, so the thing counting POSTs has
to outlive it. It is seeded from the authority under test, and it prints one JSON line carrying its
URL and two fingerprints.

```sh
stop_stub() {
  if [ -n "$stubpid" ]; then kill "$stubpid" 2>/dev/null; wait "$stubpid" 2>/dev/null; fi
}
start_stub() {
  stop_stub
  : > "$DRILL/stub.json"
  ./dist/stubd -addr 127.0.0.1:8687 -mode rotate -seed-from "$AUTH" > "$DRILL/stub.json" 2>&1 &
  stubpid=$!
  until [ -s "$DRILL/stub.json" ]; do sleep 0.05; done
  STUB="$(jq -r .url "$DRILL/stub.json")"
}
```

`GET /drill/state` is the assertion surface, not a log line someone has to believe. Every reader below
goes through it.

```sh
fp()        { jq -r '.providers.nous.refresh_token' "$AUTH" | tr -d '\n' | sha256sum | cut -c1-16 | sed 's/^/sha256:/'; }
access_fp() { jq -r '.providers.nous.access_token'  "$AUTH" | tr -d '\n' | sha256sum | cut -c1-16 | sed 's/^/sha256:/'; }
epoch()     { jq -r '.providers.nous.credential_epoch // "absent"' "$AUTH"; }
phase()     { jq -r '.phase' "$KERYX_STATE_DIR/refresh-inflight.json" 2>/dev/null || echo none; }
stub()      { curl -fsS "$STUB/drill/state"; }
posts()     { stub | jq -r .posts; }
upstream()  { stub | jq -r .upstream; }
sfield()    { stub | jq -r ".$1"; }
mode()      { curl -fsS "$STUB/drill/mode?mode=$1" > /dev/null; }
```

`posts` counts token-endpoint requests; `upstream` counts the inference routes the stub answered as the
drill's upstream, including the `401`s that drive a refresh. A row that expects a forwarded request to
reach the stub asserts on `upstream`, never on a log line.

`fp` computes the same value the stub puts in `refresh_fp` and the journal puts in
`refresh_fingerprint`: the first eight bytes of the SHA-256 of the token, prefixed `sha256:`
(`Fingerprint` in `internal/cred/refresh.go`). It is a fingerprint, not the token, and it is safe to
paste into a PR. Where a row compares `fp()` with `sfield refresh_fp`, the authority and the portal
agree on which token is current without either being printed.

## The seam that makes a kill deterministic

A kill at "just after the journal" is not something you can time by hand. `internal/cred` gets one hook
for it: when `KERYX_DRILL_PAUSE` names a point and the process is a drill, it writes one line to stderr
and blocks until it is killed. It cannot skip a write, reorder one, or return early; waiting is the
only thing it does, so a drill with the hook is a drill without it, at a chosen instant.

| `KERYX_DRILL_PAUSE` | Where it blocks | What is already durable |
|---|---|---|
| `before-sent-journal` | `redeem()`, before the `sent` journal write (`refresh.go`) | nothing but the pre-drill copy |
| `after-sent-journal` | `redeem()`, after `sent` is durable and before `post()` | journal `{phase: sent}` |
| `after-answered-journal` | `redeem()`, after the `answered` journal is durable and before the authority write | journal `{phase: answered, status: 200, body}` |
| `mid-authority-write` | `writeFileAtomic()`, after the temp file's `fsync` and before the `rename`, for `auth.json` only | journal `answered`, `.bak`, a complete temp file (swept by the next write for `auth.json`) |

These are the four points of [PLAN.md §9](../plan/PLAN.md), named so that the name says which file is
already durable. The third and fourth fire only for a 200: a non-200 journal is never replayed to
write an authority, so there is no token answer to pause before applying. A non-200 answer may still
keep its answered journal as durable `CHALLENGE` or possibly-spent state (rows R/R2), and it is
written in the same place, just without a pause point.

Wait for the pause line; never `sleep` a guessed number of seconds.

```sh
until grep -q 'drill pause' "$DRILL/run.log" 2>/dev/null; do sleep 0.05; done
```

The command arms the seam after its path checks (`cred.EnableDrillSeam`); the environment variable
alone is inert, so a daemon that never calls it ignores `KERYX_DRILL_PAUSE` under any `TMPDIR`. The
hook is a test-only seam and the guard allows it. `internal/guard/guard.go` fails the build when a
production file *assigns* one of the names in `seamNames` (`RuleSeamTestOnly`), and that list carries
`drillBlock`, the function the pause calls, and `drillRoot`, the root the command arms. The setter
`EnableDrillSeam` has to assign `drillRoot`, so the rule asks the syntax tree which function the
assignment is in and allows exactly that one — by file and receiver as well as name, so a method with
the same name is not it: `drillRoot = "/"` anywhere else fails, including inside an anonymous function,
and so does taking the seam's address. A table test replaces `drillBlock` to read the disk at the instant and carry
on; `TestPausePointsStopWhereTheRunbookSays` pins what is on disk at each of the four points, so a
pause that moves one line fails a test instead of making a row below quietly meaningless.

The seam is inert for any path outside the root the command armed, whatever the variable says, so one
stray `export KERYX_DRILL_PAUSE` cannot park a real `keryx serve` mid-write: production serve never
calls `EnableDrillSeam`, so the root stays empty and the live authority is outside it. `serve --drill`
calls it only after the same sandbox checks as the drill commands, with the sandbox root, so a paused
serve is still confined to throwaway state. There is no `package cred_test` here, and there cannot be one in `internal/cred`: the stub
imports `internal/cred` for `Fingerprint`, and Go refuses a test binary that would need both. So
`TestPausePointsStopWhereTheRunbookSays` drives the seam with its own `httptest` portal, and
`scripts/drill-e2e.sh` drives the real stub through the CLI.

## The cases

The copy is a Hermes file, so it carries no `credential_epoch`: `epoch()` prints `absent`. Keryx reads
that as 0 and refuses to write an authority at epoch 0 (`Write` returns `ErrEpochUnset`), so the first
Keryx write lands `credential_epoch: 1`. Every case starts from that copy, so the rows below assert
literal numbers: one refresh ends at 1, two end at 2. If your copy already carries an epoch `N` because
Keryx has written to this account before, add `N` to every epoch in the table.

`F0` is `fp()` before the case starts and `F1` is the fingerprint of the token the stub issues first.
Run one case at a time from a pristine copy.

| # | What you kill, and where | On disk at that instant | Next start must | Assertion | If the code is wrong |
|---|---|---|---|---|---|
| 1 | `KERYX_DRILL_PAUSE=before-sent-journal`, stub `rotate`; kill when the pause line appears | No journal. `auth.json` is the copy: `epoch()=absent`, fingerprint `F0`, no `.bak`, no witness file. The stub has seen nothing (`posts()=0`) | Nothing to resolve. A forced refresh is allowed and POSTs once | `posts()=1`, `epoch()=1`, `fp()=F1` and equals `sfield refresh_fp`, `access_fp()` equals `sfield access_fp`, `phase()=none` | The request left without its journal: the next start has no evidence and POSTs again, and the second redemption of `F0` is `refresh_token_reused`, which revokes the chain |
| 2a | `KERYX_DRILL_PAUSE=after-sent-journal`, stub `rotate`; kill when the pause line appears | Journal `{phase: sent, epoch: 0, refresh_fingerprint: F0}`. `auth.json` untouched at `absent`/`F0`. No `.bak`. The stub has not rotated, so `F0` is unspent and `sfield refresh_fp` is still `F0` | Refuse to POST and report `unknown`. Keep the journal, serve the unexpired access token | `posts()=0`, `phase()=sent`, `epoch()=absent`, `fp()=F0`, `sfield revoked=false` | A POST while the file says `sent`. Here the token was unspent and the harm is invisible, which is why 2b is the row that matters |
| 2b | Stub `hang`, no pause; kill once `sfield refresh_fp` is no longer `F0`, before the answer can arrive | Journal `{phase: sent}`, epoch `0`, `F0`. `auth.json` untouched. The stub has rotated and holds `F1`, which no file on disk has | Identical to 2a: refuse, `unknown`, no POST, serve the unexpired access token | `posts()=1`, `phase()=sent`, `epoch()=absent`, `fp()=F0`, `sfield refresh_fp` is `F1`, `sfield revoked=false` | A second POST of `F0`: the stub answers `refresh_token_reused`, sets `revoked`, and both tokens die, the spent one and the one no file kept. This is the failure the journal exists for |
| 3 | `KERYX_DRILL_PAUSE=after-answered-journal`, stub `rotate` | Journal `{phase: answered, status: 200, body: <the token answer>}`, epoch `0`, `F0`. `auth.json` untouched at `absent`/`F0`. No `.bak` | Replay the journaled answer: write epoch `1` with `F1`, unlink the journal. No POST | `posts()=1`, `phase()=none`, `epoch()=1`, `fp()=F1` and equals `sfield refresh_fp`, `access_fp()` equals `sfield access_fp` | Either a POST that ignores the answer, which redeems `F0` twice, or the answer applied twice, which lands at `2` with a token already spent |
| 4 | `KERYX_DRILL_PAUSE=mid-authority-write`, stub `rotate` | Journal `answered`. `.bak` holds the pre-drill file (`absent`, `F0`). `auth.json` still `absent`/`F0`. A `.keryx-*` temp beside `auth.json` holds the complete `1`/`F1` document | Same as 3: replay the journal, write, unlink; the write sweeps the killed writer's temp for `auth.json` if its identity is provably dead | `posts()=1`, `phase()=none`, `epoch()=1`, `fp()=F1`, `.bak` reads `absent`, `access_fp()` equals `sfield access_fp`, no provably-dead writer's `.keryx-*` in the authority directory when the sweep succeeds | The authority durable before its journal: a kill here loses the rotated token with no record, the next start sees `absent` and POSTs a spent token. A surviving temp is a second complete authority beside the first |
| C | Nothing is killed. Stub `rotate`, one refresh, then a second refresh | After the first: `epoch()=1`, `F1`, no journal, `posts()=1` | The second refresh redeems `F1`, the token the first one wrote | `posts()=2`, `epoch()=2`, `fp()` equals `sfield refresh_fp`, `sfield revoked=false` | Two POSTs for one refresh, or a second refresh that presents `F0`, which the first one already spent. A red control means every green row above is meaningless |
| R | Nothing is killed. Stub `500`, one refresh | Answered journal `{phase: answered, status: 500, refresh_fingerprint: F0}` kept; `auth.json` untouched at `absent`/`F0`. The stub has rotated nothing (`sfield refresh_fp` is still `F0`) | Refuse without a POST (second refresh and boot exit `5`): the status alone cannot prove the token was unspent. `serve` boots on it, serves the unexpired token, and after expiry answers 503. A new login/new chain makes the stale journal stale and lets the new grant refresh | `posts()=1`, `epoch()=absent`, `fp()=F0`, `phase()=answered`, journal status `500`, `sfield revoked=false`, first exit `5`; second refresh and boot exit `5` with `posts()=1` and journal kept; after `login --paste` with a fresh token + fresh stub, exit `0`, `posts()=1` on that fresh stub, `phase()=none`, `epoch()=2`, `fp()` equals `sfield refresh_fp`, `revoked=false` | Old behaviour unlinked the journal and let a retry POST `F0` again; safe here only because the stub did not rotate, while the code cannot know that from a status. A refusal that exited `2` or quarantined would page a human for a transient 5xx |
| R2 | Nothing is killed. Stub `500after`, one refresh | Answered journal `{phase: answered, status: 500, refresh_fingerprint: F0}` kept; `auth.json` untouched at `absent`/`F0`. The stub rotated to `F1`, `posts()=1`, and the chain is not revoked | Same as R: refuse without a POST (second refresh and boot exit `5`), never redeem `F0` again; boot serve keeps the unexpired token; a new login/new chain clears the stale journal | `posts()=1`, `epoch()=absent`, `fp()=F0`, `phase()=answered`, journal status `500`, `sfield refresh_fp` is no longer `F0`, `sfield revoked=false`, first exit `5`; second refresh and boot exit `5` with `posts()=1`, journal kept, `revoked=false`; after a new login + fresh stub, exit `0`, `phase()=none`, `epoch()=2`, `fp()` equals `sfield refresh_fp`, `revoked=false` | A retry POSTs the spent `F0`, the stub answers `refresh_token_reused` and revokes the chain; the token that no file has dies with it (#36) |
| S | `serve --drill --portal-url "$STUB"` with `KERYX_DRILL_PAUSE=after-answered-journal`; a proxied request carries a stale access token, the stub answers `401`, refreshes once and pauses; kill the daemon at the pause | Journal `answered`, epoch `0`, `F0`. `auth.json` still the seed at `absent`/`F0`. Stub rotated to `F1`, `posts()=1`, `upstream()=1`. No listener survives the kill | The successor `serve --drill --portal-url "$STUB"` replays the journal before it opens the port, then serves and forwards with `F1` | Boot log contains `boot: journal resolved as refreshed`; `epoch()=1`, `fp()=F1` and equals `sfield refresh_fp`, `access_fp()` equals `sfield access_fp`, `phase()=none`, `posts()=1` (no second POST), `sfield revoked=false`, a `/v1/models` request returns the stub's model and `upstream()` becomes `2`, SIGTERM exit `0` | The daemon forwarded to the wrong host, refreshed at the wrong host, or the successor deleted the journal instead of applying it, or re-POSTed `F0` and revoked the chain |

Row 1's next start is a refresh, because there is no journal to replay and the point is that nothing
blocks the POST. Every other row's next start is the boot path; row S's is the full `serve` command,
which is the daemon path the drill script is proving.

Rows 2a and 2b leave the same files and need opposite recovery advice, so keep them apart. In 2a the
stub's `refresh_fp` still equals `F0` and proves the POST never rotated anything, which means the
journal is the only thing blocking a refresh of an unspent token; in the drill you may delete
`refresh-inflight.json` and carry on. In 2b `refresh_fp` is `F1` and proves the opposite. Against a
real portal you cannot prove either, which is why the runbook's answer is the same for both: keep the
file and wait for the access token to expire. Do not teach yourself "delete the journal" in the drill
and then use it at 2am.

## Run one case

1. Reset to the pre-drill state. Each case starts from the copy and a fresh stub, which also resets
`posts()` to zero.

```sh
rm -rf "$KERYX_STATE_DIR/refresh-inflight.json" "$KERYX_STATE_DIR/credential-epoch" "$KERYX_STATE_DIR/credential-quarantine.json"
cp ~/.hermes/auth.json "$AUTH"
start_stub
F0="$(fp)"
```

2. Start the refresh with the case's pause, pointed at the stub, in the background, logging to one
file. Case 2b sets the stub's mode instead of a pause.

```sh
mode hang   # case 2b only; the other cases use the stub's `rotate`, which start_stub set
HOME="$DRILL_HOME" KERYX_DRILL_PAUSE=after-sent-journal \
  ./dist/keryx drill refresh --drill --portal-url "$STUB" >"$DRILL/run.log" 2>&1 &
pid=$!
```

Start the binary directly, as above. Through a shell function, `$!` is the function's subshell and
not keryx: the kill then leaves keryx alive holding `auth.lock`, and every later command in the row
exits 5, which looks exactly like a bug in the code. If you must wrap it, `exec` in the wrapper so
the two pids are one.

3. Wait for the instant. With a pause, wait for its line. For case 2b, wait for the fingerprint, not
the counter: `posts` moves when the request is received, which is before the stub rotates, so a kill
on `posts` alone can land before the rotation and prove nothing.

```sh
until grep -q 'drill pause' "$DRILL/run.log"; do sleep 0.05; done
```

```sh
until [ "$(sfield refresh_fp)" != "$F0" ]; do sleep 0.05; done
```

4. Kill it with `SIGKILL`, so no deferred cleanup runs and nothing is flushed on the way out.

```sh
kill -9 "$pid"; wait "$pid" 2>/dev/null
```

5. Read the disk and the stub, and compare them with the row's third column. A disagreement here is a
finding even if the next start recovers.

```sh
phase(); epoch(); fp(); posts(); sfield refresh_fp; sfield revoked
ls "$DRILL_HOME/.hermes"
```

6. Start the next process and check the row's assertion.

```sh
HOME="$DRILL_HOME" ./dist/keryx drill boot --json | jq .
```

`drill boot` is the boot path and nothing else: it runs the same `Replay()` that `keryx serve` runs
before it listens, prints the status snapshot, and exits. It writes the authority when it applies an
answer, so it is held to the same throwaway rule as `refresh`. One refusal exists here and not in
`serve`: a journal that is neither this chain's nor one rotation behind it (when a usable witness
exists; without one the epoch-behind rule applies) is exit 4 instead of being deleted as stale,
because a drill's files are supposed to belong to the drill that is running. Rows 2a, 2b, 3, 4, R and
R2 assert that the POST count did not move across it. An unresolved `sent` journal prints its snapshot
and exits 2: `ErrUnknownOutcome` means a human decides, never a restart
([PLAN.md §7](../plan/PLAN.md)). An answered possibly-spent journal prints `answered/500` and exits 5
because `ErrPossiblySpent` wraps `ErrRetryable`; it still refuses without a POST and leaves the journal
for the next refresh, boot or `serve`. A lock held by another process exits 5, which is restartable.
The assertion is on the JSON and the counter; the exit code is what a service manager would read.

7. For row 1, the next start is the refresh itself.

```sh
HOME="$DRILL_HOME" ./dist/keryx drill refresh --drill --portal-url "$STUB"; echo "exit $?"
epoch(); fp(); posts(); phase()
```

## Row S: the served daemon

Row S uses the same sandbox and stub, but starts `keryx serve` instead of a drill subcommand. Prepare
a stale bearer while the stub still holds the seed, start the daemon paused after its answered journal,
and send one proxied request; the stub upstream answers it `401`, the daemon refreshes at the stub, and
the pause line marks the in-flight refresh.

```sh
rm -rf "$KERYX_STATE_DIR/refresh-inflight.json" "$KERYX_STATE_DIR/credential-epoch" "$KERYX_STATE_DIR/credential-quarantine.json"
cp ~/.hermes/auth.json "$AUTH"
start_stub
F0="$(fp)"
jq '.providers.nous.access_token = "stale-access"' "$AUTH" >"$AUTH.tmp" && mv "$AUTH.tmp" "$AUTH"
chmod 600 "$AUTH"
KERYX_DRILL_PAUSE=after-answered-journal ./dist/keryx serve --addr 127.0.0.1:0 \
  --drill --portal-url "$STUB" >"$DRILL/serve.log" 2>&1 &
child=$!
until grep -q '^keryx: serving http://' "$DRILL/serve.log"; do sleep 0.05; done
SERVE_ADDR="$(sed -n 's/^keryx: serving http:\/\/\([^ ]*\).*/\1/p' "$DRILL/serve.log" | head -n1)"
curl -sS --max-time 15 "http://$SERVE_ADDR/v1/models" >/dev/null 2>&1 &
until grep -q 'drill pause' "$DRILL/serve.log"; do sleep 0.05; done
phase(); epoch(); posts(); upstream(); sfield refresh_fp; sfield revoked
```

At the pause: `phase()=answered`, `epoch()=absent`, `fp()=F0`, `posts()=1`, `upstream()=1`, and the
stub's `refresh_fp` is no longer `F0`. Kill the daemon with `SIGKILL` while that refresh is in flight —
the answered journal is the only record of the rotated token. Then start the successor with the same
flags and no pause:

```sh
kill -9 "$child"; wait "$child" 2>/dev/null
./dist/keryx serve --addr 127.0.0.1:0 --drill --portal-url "$STUB" >"$DRILL/serve-successor.log" 2>&1 &
child=$!
until grep -q '^keryx: serving http://' "$DRILL/serve-successor.log"; do sleep 0.05; done
grep 'journal resolved' "$DRILL/serve-successor.log"
epoch(); fp(); access_fp(); phase(); posts(); sfield upstream; sfield revoked
```

Expect `boot: journal resolved as refreshed` before the serving line, `epoch()=1`, `fp()` equal to the
stub's `refresh_fp`, `access_fp()` equal to its `access_fp`, no journal, `posts()=1`, and
`sfield revoked=false`. A `/v1/models` request against the successor's address returns the stub's
model and moves `upstream()` to `2`; then `SIGTERM` stops it with exit `0`.

## The positive control

Run it first, on a fresh sandbox, before any kill. If it fails, the drill is not measuring anything.

```sh
rm -rf "$KERYX_STATE_DIR/refresh-inflight.json" "$KERYX_STATE_DIR/credential-epoch" "$KERYX_STATE_DIR/credential-quarantine.json"
cp ~/.hermes/auth.json "$AUTH"
start_stub
HOME="$DRILL_HOME" ./dist/keryx drill refresh --drill --portal-url "$STUB"; echo "exit $?"
epoch(); fp(); posts(); sfield refresh_fp
HOME="$DRILL_HOME" ./dist/keryx drill refresh --drill --portal-url "$STUB"; echo "exit $?"
epoch(); fp(); posts(); sfield refresh_fp; sfield revoked
```

Expect both exits `0`, `posts()` at 2, `epoch()` at 2, and after each run `fp()` equal to
`sfield refresh_fp`. The second run is the one that matters: if it had presented `F0`, the stub would
have answered `refresh_token_reused`, set `revoked`, and the exit would not be `0`. Equal fingerprints
after two POSTs are the proof that the second redemption used the token the first one wrote.

## The stub's modes

The vocabulary is the stub's, from `internal/drill/stub.go` and `docs/subsystems/drill.md` (#34):
`rotate`, `500`, `500after`, `428`, `edge403`, `deny403`, `hang`. `mode <name>` switches it mid-run,
which is how one stubd can rotate once and then refuse.

| Mode | Rotates | What it is for |
|---|---|---|
| `rotate` | yes | cases 1, 3, 4 and the control |
| `hang` | yes | case 2b: the rotation happened and the answer never arrives |
| `500` | no | refused, token still good, but indistinguishable from a post-spend 5xx: `ErrRetryable` + `ErrPossiblySpent`, exit `5` (row R). Answered journal kept; no retry POSTs the same grant on refresh, boot, ticker or 401 until a new login replaces it |
| `500after` | **yes** | the 5xx that arrives after the grant was spent: same durable possibly-spent refusal, answered journal kept, chain not revoked (row R2) |
| `edge403` | no | the edge refused: `x-vercel-mitigated`, plain `ErrRetryable`, journal unlinked, keep the credential |
| `deny403` | no | the grant refused: terminal, quarantine recorded, sign in, never retry |
| `428` | no | a kill criterion, not a retry: `ErrChallenge`, exit 2, the answered journal is kept as the durable CHALLENGE state |

The journal is removed for a terminal refusal (after quarantine) and for a plain edge or 4xx
retryable answer that is not possibly spent. It is kept for a `428` / `challenge_required` answer as
the durable CHALLENGE state, and for any endpoint 5xx or unrecognised non-2xx answer as durable
possibly-spent uncertainty. `500after` rotates and then answers 500; Keryx keeps its answered journal
and returns `ErrRetryable` wrapping `ErrPossiblySpent`, so neither `drill refresh`, `drill boot`,
`serve` boot/401/ticker nor a direct refresh POSTs that grant again. The chain stays unrevoked
(`revoked=false`). A pre-spend `500` cannot be told apart from a post-spend 5xx by status alone, so
it pays the same availability cost until the access token expires and a human runs `keryx login`
(or a peer rotation changes the grant); a new login changes the refresh token and makes the old
journal stale, so the next refresh discards it. `serve` boots on the answered possibly-spent journal
and serves the unexpired access token, answers 503 after expiry, and `status` reports `UNKNOWN`
`journal_possibly_spent`. Rows R and R2 assert both; ADR 0010 records the decision.

## What a red row means

A row is red when the next start POSTs a second time, when it applies an answer twice, or when the disk
state at the kill does not match its row. Do not retry the drill to see whether it goes green: an extra
POST is the action that spends the token, and the second one in a chain is the one that revokes it.

Stop the run, keep `$DRILL` as it is, and open a bug with the `drill boot --json` (or
`drill refresh`) output, the row number, the `/drill/state` line, and the journal file. The journal body is credential material under the `answered`
phase, so paste the phase and the `refresh_fingerprint`, not the `body`.

## Cleaning up

```sh
stop_stub
sha256sum -c "$DRILL/real-auth.sum"
rm -rf "$DRILL"
unset DRILL DRILL_HOME KERYX_STATE_DIR AUTH STUB stubpid
```

The checksum check is the one step that proves the drill stayed in its sandbox.

A killed process cannot run `writeFileAtomic`'s deferred cleanup, so case 4 leaves a `.keryx-*` file in
the directory it was writing to, which here is `$DRILL_HOME/.hermes` and goes away with the directory.
The file is complete and fsynced and holds the same document the replay writes; only the rename never
happened. The next write for the same target attempts to sweep it when the sweep can prove the writer
is dead: the temp name carries the writer's pid, boot id, PID namespace, time namespace and process
start identity (with `kill(pid, 0)` corroborating a missing `/proc` entry). Case 4's replay writes
`auth.json`, so a successful boot whose sweep succeeds leaves no provably dead writer's `.keryx-*` in
the authority directory; the same sweep runs for `auth.json` on the next login or refresh that writes
`auth.json`. The sweep is best-effort: if the directory cannot be listed or a temp cannot be removed,
the write still succeeds and the temp stays.

```sh
ls ~/.hermes/.keryx-* 2>/dev/null
```

Anything that prints is a temp from a run that escaped the sandbox, or an older identity-less
`.keryx-*` file the sweep cannot prove dead and therefore leaves alone: check the checksum above, then
delete the file once no `keryx` process is running. A `.keryx-*` file is never referenced by name, and
the journal replays the same answer, so removing it loses nothing.

## If a drill touches the real credential

The symptom is a refresh whose POST reached `portal.nousresearch.com`, which means the drill was
missing `--drill`, its sandbox, or both. Assume the chain is spent.

1. Stop Keryx and do not restart it. A restart is another boot path reading a journal it did not write.
2. Do not restore `auth.json.bak` (see below), do not re-run the refresh, and do not run `hermes
   update`, `hermes setup`, or `hermes pm install`.
3. Re-sign-in. The device flow in [PLAN.md §8](../plan/PLAN.md) mints a new token without a working
   CLI, and `keryx login` does the same once M2 lands.
4. Delete the drill directory. If a real POST happened, its `answered` journal body holds a real access
   token, so overwrite that file before you remove the tree:
   `: > "$KERYX_STATE_DIR/refresh-inflight.json"`, then `rm -rf "$DRILL"`.

The old refresh token is not recoverable from any file on disk once it was spent. That is the
unclosable window from [credential.md](../subsystems/credential.md), and a re-login is the whole remedy.

The same page applies when the drill rewrote the authority instead of spending it: `auth.json` carries
tokens the real chain never issued and an epoch it never reached, and `.bak` holds the real file. That
was possible before the `HOME` check existed. The real refresh token was never posted — the request
went to the stub — so it is unspent, but do not hand-restore `.bak` to prove it: if Keryx has refreshed
on this machine, the witness in `~/.local/state/keryx/credential-epoch` is what the daemon compares
against, and a restore older than the witness is refused with zero POSTs. Re-sign-in is the remedy that
needs no reasoning, and the only one that is right on a machine with no witness.

## The `.bak` rule

Never restore an `auth.json.bak` that predates the first Keryx write. Re-sign-in instead.

The reason, once: a `.bak` from before the first Keryx write holds the chain's previous refresh token,
which that first write already spent, so restoring it can only buy one doomed redemption.

You can tell which kind you have without reading Python: a pre-Keryx file has no `credential_epoch` in
it.

```sh
jq -r '.providers.nous.credential_epoch // "absent"' ~/.hermes/auth.json.bak
```

`absent` means pre-Keryx: do not restore it. An epoch below the one the witness in
`~/.local/state/keryx/credential-epoch` records is refused with zero POSTs (`refuseRestore` in
`refresh.go`); the pre-Keryx file is the one case that costs a POST and a portal rejection, because it
carries the same chain's previous token and no epoch to compare.

## What is verified, and what is not

`make drill` runs the control, all four kill points, the refusal rows R and R2 and the served-daemon
row against the stub and asserts every value in the table above: 132 assertions in one process,
reproducible from a clean checkout. The exit codes it exercises are the ones
[PLAN.md §7](../plan/PLAN.md) names: 0 for a completed replay or a refresh, 2 for an unresolved `sent`
journal or an absent credential, and 5 for a refusal. Row R's `500` arrives before the portal rotates
while row R2's `500after` rotates first; both keep the answered journal, exit 5 from `drill
refresh`/`drill boot`, refuse a retry with zero POSTs, and leave the chain unrevoked until a new login
makes the old journal stale (ADR 0010, #36). A lock held by another process also exits 5; no row
holds one, because the command waits 30 seconds for it by default.

Still not verified:

- The derived `credential_pool.nous[0]` row. Replay and refresh do not touch it yet, so no row asserts
  it.
- A kill during the `.bak` write inside `Write`. It shares case 3's outcome, because the journal is
  `answered` and the authority is untouched, but no row runs it.
- `keryx status --json` and its text rendering are covered by the Go and UI tests (including
  `UNKNOWN journal_possibly_spent`), not by a timed shell row here.
- A 428 row is not in the #10 script yet; `terminalOrRetryable` returns `ErrChallenge`, keeps the
  answered 428 journal (the durable `CHALLENGE` state) and exits 2. Rows R and R2 cover the
  possibly-spent 500/500after path in the script; the daemon's boot, expired-503 and 401 paths for
  the same answered journal are Go tests in `cmd/keryx/serve_test.go`.
- Row S's stop is a SIGKILL at the answered pause; the graceful stop's wait for an in-flight refresh
  is a Go test (`TestServeWaitsForAnInFlightRefreshOnStop`), not a timed shell row.
