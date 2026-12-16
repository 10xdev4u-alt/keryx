# Run the crash drill

You are proving one claim: a Keryx process killed at any of four instants leaves a state that the
next start resolves without a second POST to `/api/oauth/token`. Issue #10; the code that runs the
drill lands separately.

What the drill cannot prove is the interval between the portal's answer and the durable `answered`
journal. [credential.md](../subsystems/credential.md) states that window and why no file closes it.
A kill inside it loses the rotated token, and the drill has no case for it because no runbook action
can make it correct.

Everything here runs against the stub portal in `internal/drill/` (#9), on a temporary `HOME`, in a
temporary state directory. **No case touches `portal.nousresearch.com`.** `AGENTS.md` forbids the
real portal without `--drill` and a temporary state directory, and exit 4 is the code that refuses a
drill whose state directory it does not consider safe ([PLAN.md §7](../plan/PLAN.md)).

The three facts from [credential.md](../subsystems/credential.md) govern every row: the stored
`access_token` is the inference bearer, refresh tokens are single-use and rotate, and the only copy
of a rotated token after the answer is in memory.

## Before the first case

The stub must be built and the binary must be at `dist/keryx`.

```sh
cd ~/src/keryx-capy
make build
```

Create the sandbox. `HOME` is what makes `~/.hermes` and `~/.local/state` temporary; `KERYX_STATE_DIR`
names the state directory explicitly so the assertions have one path to read.

```sh
DRILL="$(mktemp -d /tmp/keryx-drill.XXXXXX)"
export DRILL_HOME="$DRILL/home"
export KERYX_STATE_DIR="$DRILL/state"
mkdir -p "$DRILL_HOME/.hermes" "$KERYX_STATE_DIR"
AUTH="$DRILL_HOME/.hermes/auth.json"
cp ~/.hermes/auth.json "$AUTH"
chmod 600 "$AUTH"
sha256sum ~/.hermes/auth.json > "$DRILL/real-auth.sum"
```

That copy carries a live refresh token, which is the only reason to record the real file's checksum
first: at the end, `sha256sum -c "$DRILL/real-auth.sum"` must still pass. If the checksum changes,
you skipped the sandbox and the section [If a drill touches the real credential](#if-a-drill-touches-the-real-credential)
is now your problem. Never copy `auth.json` into the repository, and use a spare credential if you
have one.

Confirm the drill is pointed at loopback. `status` prints `drill` and `portal_base_url` and never
redeems ([PLAN.md §8](../plan/PLAN.md)).

```sh
HOME="$DRILL_HOME" ./dist/keryx status --drill --json | jq -r '.drill, .portal_base_url'
```

The first line must be `true` and the second a `127.0.0.1` URL. Anything else: stop.

Prove the two paths are inside the sandbox before you run anything that writes. `keryx` refuses a
drill whose state directory it does not consider safe with exit 4 ([PLAN.md §7](../plan/PLAN.md));
this check proves the same thing without pointing a drill at the real one to watch it fail.

```sh
case "$KERYX_STATE_DIR" in "$DRILL"/*) echo "state dir inside the sandbox";; *) echo "STOP: state dir outside";; esac
case "$AUTH" in "$DRILL"/*) echo "authority inside the sandbox";; *) echo "STOP: authority outside";; esac
```

Neither line may say `STOP`.

Load the four readers used by every assertion below.

```sh
fp()    { jq -r '.providers.nous.refresh_token' "$AUTH" | tr -d '\n' | sha256sum | cut -c1-16 | sed 's/^/sha256:/'; }
epoch() { jq -r '.providers.nous.credential_epoch // "absent"' "$AUTH"; }
phase() { jq -r '.phase' "$KERYX_STATE_DIR/refresh-inflight.json" 2>/dev/null || echo none; }
posts() { wc -l < "$KERYX_STATE_DIR/stub/posts.log" 2>/dev/null || echo 0; }
```

`fp` is the same value as the journal's `refresh_fingerprint` and the witness's
`refresh_fingerprint`: the first eight bytes of the SHA-256 of the token, prefixed `sha256:`
(`Fingerprint` in `internal/cred/refresh.go`). It is a fingerprint, not the token, and it is safe to
paste into a PR.

## The seam that makes a kill deterministic

A kill at "just after the journal" is not something you can time by hand. `internal/cred` gets one
hook for it: when `KERYX_DRILL_PAUSE` names a point and the process is a drill, it writes one line to
stderr and blocks until it is killed. It cannot skip a write, reorder one, or return early; waiting is
the only thing it does, so a drill with the hook is a drill without it, at a chosen instant.

| `KERYX_DRILL_PAUSE` | Where it blocks | What is already durable |
|---|---|---|
| `before-sent-journal` | `redeem()`, before the `sent` journal write (`refresh.go`) | nothing but the pre-drill copy |
| `after-sent-journal` | `redeem()`, after `sent` is durable and before `post()` | journal `{phase: sent}` |
| `after-answered-journal` | `redeem()`, after the `answered` journal is durable and before the authority write | journal `{phase: answered, status: 200, body}` |
| `mid-authority-write` | `writeFileAtomic()`, after the temp file's `fsync` and before the `rename`, for `auth.json` only | journal `answered`, `.bak`, a complete temp file |

These are the four points of [PLAN.md §9](../plan/PLAN.md), named so that the name says which file is
already durable. The third and fourth fire only for a 200: a non-200 journal is unlinked immediately
after it is written, so there is nothing to find there.

Wait for the pause line; never `sleep` a guessed number of seconds.

```sh
until grep -q 'drill pause' "$DRILL/run.log" 2>/dev/null; do sleep 0.05; done
```

The hook is a test-only seam and the guard has to allow it. `internal/guard/guard.go` fails the build
when anything outside a `_test.go` file *assigns* one of the names in `seamNames`
(`RuleSeamTestOnly`). Reading `KERYX_DRILL_PAUSE` inside `internal/cred` is a read, not an
assignment, so the guard allows this seam as written. If the code half instead exposes an assignable
`drillPause` variable so table tests can drive the same point, that name must join `seamNames` in the
same change, or a production assignment could make the seam a no-op and no test would notice.

## The cases

`E` is `epoch()` and `F0` is `fp()` before the case starts. `F1` is the fingerprint of the token the
stub issues first. Run one case at a time from a pristine copy.

| # | What you kill, and where | On disk at that instant | Next start must | Assertion | If the code is wrong |
|---|---|---|---|---|---|
| 1 | `KERYX_DRILL_PAUSE=before-sent-journal`, stub `ok`; kill when the pause line appears | No journal. `auth.json` is the copy: epoch `E`, fingerprint `F0`, no `.bak`, no witness file. The stub has seen nothing | Nothing to resolve. A forced refresh is allowed and POSTs once | `posts()=1`, `epoch()=E+1`, `fp()=F1`, `phase()=none` | The request left without its journal: the next start has no evidence and POSTs again, and the second redemption of `F0` is `refresh_token_reused`, which revokes the chain |
| 2a | `KERYX_DRILL_PAUSE=after-sent-journal`, stub `ok`; kill when the pause line appears | Journal `{phase: sent, epoch: E, refresh_fingerprint: F0}`. `auth.json` untouched at `E`/`F0`. No `.bak`. The stub has seen nothing, so `F0` is unspent | Refuse to POST and report `unknown`. Keep the journal, serve the unexpired access token | `posts()=0`, `phase()=sent`, `epoch()=E`, `fp()=F0` | A POST while the file says `sent`. Here the token was unspent and the harm is invisible, which is why 2b is the row that matters |
| 2b | Stub `rotate-then-hang`, no pause; kill when the stub's POST line appears, before its answer can arrive | Journal `{phase: sent}`, epoch `E`, `F0`. `auth.json` untouched. The stub has spent `F0` and holds the rotation nobody received | Identical to 2a: refuse, `unknown`, no POST, serve the unexpired access token | `posts()=1`, `phase()=sent`, `epoch()=E`, `fp()=F0` | A second POST of `F0`: the portal answers `refresh_token_reused`, marks the chain revoked, and both tokens die, the spent one and the one no file kept. This is the failure the journal exists for |
| 3 | `KERYX_DRILL_PAUSE=after-answered-journal`, stub `ok` | Journal `{phase: answered, status: 200, body: <the token answer>}`, epoch `E`, `F0`. `auth.json` untouched at `E`/`F0`. No `.bak` | Replay the journaled answer: write epoch `E+1` with `F1`, unlink the journal. No POST | `posts()=1`, `phase()=none`, `epoch()=E+1`, `fp()=F1` | Either a POST that ignores the answer, which redeems `F0` twice, or the answer applied twice, which lands at `E+2` with a token already spent |
| 4 | `KERYX_DRILL_PAUSE=mid-authority-write`, stub `ok` | Journal `answered`. `.bak` holds the pre-drill file (`E`, `F0`). `auth.json` still `E`/`F0`. A `.keryx-*` temp beside `auth.json` holds the complete `E+1`/`F1` document | Same as 3: replay the journal, write, unlink | `posts()=1`, `phase()=none`, `epoch()=E+1`, `fp()=F1`, `.bak` epoch `E` | The authority durable before its journal: a kill here loses the rotated token with no record, the next start sees `E` and POSTs a spent token |
| C | Nothing is killed. Stub `ok`, one refresh, then a second refresh | After the first: epoch `E+1`, `F1`, no journal, one POST logged | The second refresh redeems `F1`, the token the first one wrote | `posts()=2`, `epoch()=E+2`, `fp()=F2`, and line 2 of `posts.log` carries `F1` as `refresh_fingerprint` | Two POSTs for one refresh, or a second refresh that presents `F0`, which the first one already spent. A red control means every green row above is meaningless |

Row 1's next start is a refresh, because there is no journal to replay and the point is that nothing
blocks the POST. Every other row's next start is the boot path.

Rows 2a and 2b leave the same files and need opposite recovery advice, so keep them apart. In 2a the
stub's log is empty and proves the POST never left, which means the journal is the only thing blocking
a refresh of an unspent token; in the drill you may delete `refresh-inflight.json` and carry on. In
2b the log has one line and proves the opposite. Against a real portal you cannot prove either, which
is why the runbook's answer is the same for both: keep the file and wait for the access token to
expire. Do not teach yourself "delete the journal" in the drill and then use it at 2am.

## Run one case

1. Reset to the pre-drill state. Each case starts from the copy and an empty stub.

```sh
rm -rf "$KERYX_STATE_DIR/stub" "$KERYX_STATE_DIR/refresh-inflight.json" "$KERYX_STATE_DIR/credential-epoch"
cp ~/.hermes/auth.json "$AUTH"
E="$(epoch)"; F0="$(fp)"
```

2. Start the refresh with the case's pause and stub mode, in the background, logging to one file.

```sh
HOME="$DRILL_HOME" KERYX_DRILL_PAUSE=after-sent-journal \
  ./dist/keryx drill refresh --stub ok >"$DRILL/run.log" 2>&1 &
pid=$!
```

3. Wait for the instant. With a pause, wait for its line. For case 2b, wait for the stub to log the
POST, which it does before it rotates and hangs.

```sh
until grep -q 'drill pause' "$DRILL/run.log"; do sleep 0.05; done
```

```sh
until [ -s "$KERYX_STATE_DIR/stub/posts.log" ]; do sleep 0.05; done
```

4. Kill it with `SIGKILL`, so no deferred cleanup runs and nothing is flushed on the way out.

```sh
kill -9 "$pid"; wait "$pid" 2>/dev/null
```

5. Read the disk and compare it with the row's third column. A disagreement here is a finding even if
the next start recovers.

```sh
phase(); epoch(); fp(); posts()
ls "$DRILL_HOME/.hermes"
```

6. Start the next process and check the row's assertion.

```sh
HOME="$DRILL_HOME" ./dist/keryx drill boot --json | jq .
```

`drill boot` is the boot path and nothing else: it runs the same `Replay()` that `keryx serve` runs
before it listens, prints the status snapshot, and exits. Rows 2a, 2b, 3 and 4 assert that the POST
count did not move across it. An unresolved `sent` journal makes the run exit non-zero after it
prints; the assertion is on the JSON and on the counter, not on the exit code, because the mapping
from `ErrUnknownOutcome` to a code is not written yet.

7. For row 1, the next start is the refresh itself.

```sh
HOME="$DRILL_HOME" ./dist/keryx drill refresh --stub ok; echo "exit $?"
epoch(); fp(); posts(); phase()
```

## The positive control

Run it first, on a fresh sandbox, before any kill. If it fails, the drill is not measuring anything.

```sh
rm -rf "$KERYX_STATE_DIR/stub" "$KERYX_STATE_DIR/refresh-inflight.json" "$KERYX_STATE_DIR/credential-epoch"
cp ~/.hermes/auth.json "$AUTH"
HOME="$DRILL_HOME" ./dist/keryx drill refresh --stub ok; echo "exit $?"
epoch(); fp(); posts(); phase()
HOME="$DRILL_HOME" ./dist/keryx drill refresh --stub ok; echo "exit $?"
epoch(); fp(); posts()
jq -r '.refresh_fingerprint' "$KERYX_STATE_DIR/stub/posts.log"
```

Expect both exits `0`, `posts()` at 2, `epoch()` at `E+2`, and the second line of the log carrying
the fingerprint of the token the first refresh wrote, which is `fp()` measured between the two runs.
That value is what proves the second redemption used the rotated token rather than the one it
replaced.

## The stub's modes

Each mode is one line of the stub's contract from #9. The table uses `ok` and `rotate-then-hang`; the
rest reproduce the classification in [credential.md](../subsystems/credential.md) and belong in the
same drill because a rejection that survives a restart is the latch that `LESSONS.md` records.

| `--stub` | What it answers | What it proves after a restart |
|---|---|---|
| `ok` | 200 with a rotated refresh token | the happy path and every journal replay |
| `rotate-then-hang` | spends the token, then holds the response past the 75 s deadline | `sent` is unknown, not "not sent" |
| `500` | 500, no rotation | `ErrRetryable`, journal unlinked, the next tick may POST |
| `403` | 403 with no `error` key and no `x-vercel-mitigated` | `invalid_grant`, terminal: sign in, do not retry |
| `403-mitigated` | 403 with `x-vercel-mitigated` | retryable: the edge, not the grant, so the credential is kept |
| `428` | 428 | stop the design, not retry |

The journal must be gone after each of these, which is what stops a rejection from outliving the
sign-in that fixes it. Recorded, not asserted: `terminalOrRetryable` in `refresh.go` returns
`ErrRetryable` for a 428 today, while [PLAN.md §11](../plan/PLAN.md) and
[code-standards.md](../code-standards.md) call a 428 a kill criterion. The drill should not encode
either answer until the code half decides, so the 428 row has no assertion here.

## What a red row means

A row is red when the next start POSTs a second time, when it applies an answer twice, or when the
disk state at the kill does not match its row. Do not retry the drill to see whether it goes green:
an extra POST is the action that spends the token, and the second one in a chain is the one that
revokes it.

Stop the run, keep `$DRILL` as it is, and open a bug with `keryx status --json`, the row number, the
`posts.log` lines, and the journal file. The journal body is credential material under the `answered`
phase, so paste the phase and the `refresh_fingerprint`, not the `body`.

## Cleaning up

```sh
sha256sum -c "$DRILL/real-auth.sum"
rm -rf "$DRILL"
unset DRILL DRILL_HOME KERYX_STATE_DIR AUTH
```

The checksum check is the one step that proves the drill stayed in its sandbox.

A killed process cannot run `writeFileAtomic`'s deferred cleanup, so case 4 leaves an incomplete
`.keryx-*` file in the directory it was writing to, which here is `$DRILL_HOME/.hermes` and goes away
with the directory.

```sh
ls ~/.hermes/.keryx-* 2>/dev/null
```

Anything that prints is a temp file from a run that escaped the sandbox: check the checksum above,
then delete the file once no `keryx` process is running. A `.keryx-*` file is an unfinished write that
is never referenced by name, so removing it loses nothing.

## If a drill touches the real credential

The symptom is a refresh whose POST reached `portal.nousresearch.com`, which means the drill was
missing `--drill`, its sandbox, or both. Assume the chain is spent.

1. Stop Keryx and do not restart it. A restart is another boot path reading a journal it did not
   write.
2. Do not restore `auth.json.bak` (see below), do not re-run the refresh, and do not run
   `hermes update`, `hermes setup`, or `hermes pm install`.
3. Re-sign-in. The device flow in [PLAN.md §8](../plan/PLAN.md) mints a new token without a working
   CLI, and `keryx login` does the same once M2 lands.
4. Delete the drill directory. If a real POST happened, its `answered` journal body holds a real
   access token, so overwrite that file before you remove the tree: `: > "$KERYX_STATE_DIR/refresh-inflight.json"`,
   then `rm -rf "$DRILL"`.

The old refresh token is not recoverable from any file on disk once it was spent. That is the
unclosable window from [credential.md](../subsystems/credential.md), and a re-login is the whole
remedy.

## The `.bak` rule

Never restore an `auth.json.bak` that predates the first Keryx write. Re-sign-in instead.

The reason, once: a `.bak` from before the first Keryx write holds the chain's previous refresh
token, which that first write already spent, so restoring it can only buy one doomed redemption.

You can tell which kind you have without reading Python: a pre-Keryx file has no `credential_epoch`
in it.

```sh
jq -r '.providers.nous.credential_epoch // "absent"' ~/.hermes/auth.json.bak
```

`absent` means pre-Keryx: do not restore it. An epoch below the one the witness in
`~/.local/state/keryx/credential-epoch` records is refused with zero POSTs (`refuseRestore` in
`refresh.go`); the pre-Keryx file is the one case that costs a POST and a portal rejection, because it
carries the same chain's previous token and no epoch to compare.

## What is not verified here

- `keryx drill refresh` and `keryx drill boot` do not exist yet. The flags, the stub modes and the
  `KERYX_DRILL_PAUSE` names are the contract this page needs from the code half of #10 and #9.
- `KERYX_STATE_DIR` is not read anywhere in the tree today. `Refresher.StateDir` is a struct field,
  and `cmd/keryx` is still a usage stub.
- The stub's `posts.log` and its persisted chain under `$KERYX_STATE_DIR/stub/` are requirements, not
  observations. The stub in #9 is described as `httptest`, which dies with the process that hosts it,
  so a POST count that must survive a `SIGKILL` has to be on disk.
- The exit code for a `sent` journal at boot. [PLAN.md §7](../plan/PLAN.md) maps 0, 2, 3, 4 and 5 and
  names neither `ErrUnknownOutcome` nor an `unknown` exit, and no code maps it yet, so the rows assert
  on `drill boot --json` fields instead.
- The derived `credential_pool.nous[0]` row. Replay and refresh do not touch it yet, so no row
  asserts it.
