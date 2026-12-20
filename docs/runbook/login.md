# Log in again

You are replacing the credential. This is the only operation besides a refresh that can write
`providers.nous`, and it is the recovery for every state the refresh contract cannot repair: no
credential at all, a terminal refusal (`invalid_grant`, `refresh_token_reused`), or an `unknown`
state that has outlived the access token. Issue #11.

The device flow needs no browser on this machine and no port to open. A code is printed; a human
approves it anywhere; the poll that is already running becomes the credential. `--paste` is the
recovery when even that is impossible: it sends nothing and stores an answer a human obtained
elsewhere.

What this page does **not** tell you to do is restore `auth.json.bak`. A backup is a spent token.
[credential.md](../subsystems/credential.md) says why the witness exists to refuse it.

## When

| State | Act |
|---|---|
| `absent` — no `providers.nous` | log in; a file with only another provider keeps it, gains the entry, and makes `nous` active |
| `quarantined` — a terminal code from the portal | log in, and keep the old file for forensics |
| `challenge` — the portal answered 428 / `challenge_required` | **stop** — a kill criterion in the plan. Do not retry; the answered journal stays as the durable CHALLENGE state. A new login (a different refresh chain) discards it |
| `unknown` — journal `sent`, no answer | **wait.** Serve the unexpired token. Log in only after `access_expires_at` has passed |
| `epoch_regressed` — the authority is older than the witness | log in; the restored file is spent |
| `epoch_exhausted` — the counter cannot advance (hand-edited state) | do not retry; move the file that holds the counter aside deliberately, as below |
| `ok`, `expiring` | nothing; the ticker owns this |

Re-logging in early is not a harmless retry. If the portal already rotated the token and only the
answer was lost, the credential in the file is the one that still works, and replacing it discards
the only copy of the chain.

## Normal path

```sh
keryx login
```

It prints the verification URI and the short code, then waits. Approve in any browser, on any
machine. The exit codes are [PLAN.md §7](../plan/PLAN.md):

| Exit | Meaning |
|---|---|
| `0` | stored; the line names the authority, its epoch and the access token's expiry |
| `2` | refused: the human denied it, the code expired, the grant has no refresh token or no usable expiry, or the authority on disk cannot be read (nothing was written); or the credential was stored but its supporting state (witness or quarantine) could not be repaired (the message says which) |
| `4` | misuse: a non-https portal, a portal that is or resolves to a local address without `--drill` (a local or private `HTTPS_PROXY` is refused too), `--drill` without a throwaway sandbox, or a filesystem without working `flock` |
| `5` | the lock is held by another process, or the portal did not answer. Nothing was written; safe to retry |

`--no-browser` never tries to open one. `--timeout 15m` bounds the wait and matches the code's own
lifetime.

## No browser at all: `--paste`

Run the two requests anywhere — another machine, a colleague's shell, the runbook's own curls:

```sh
curl -sS -X POST https://portal.nousresearch.com/api/oauth/device/code \
     -d client_id=hermes-cli -d scope=inference:invoke
# approve at the verification_uri it printed, then:
curl -sS -X POST https://portal.nousresearch.com/api/oauth/token \
     -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
     -d client_id=hermes-cli -d device_code=<device_code>
```

The second answer is a JSON token object. Paste it into `keryx login --paste` on the machine that
will hold it, and end with Ctrl-D:

```sh
keryx login --paste
{"access_token":"…","refresh_token":"…","token_type":"Bearer","scope":"inference:invoke"}
```

A whole `auth.json` is accepted too — the `providers` key decides which shape it is, and only
`providers.nous` is imported. The file you are writing keeps its other providers; the pasted
document's do not travel with it. The expiry is taken from `expires_at`, else the access token's own `exp` claim,
else `now+expires_in`. A grant with none of the three is refused rather than given an invented
lifetime. A grant whose `scope` is present and does not include `inference:invoke` is refused: it
would be stored and could not serve.

A wholesale re-paste of the file's own token is refused (`ErrLoginRefused`): the epoch would rise
while the chain stayed the one that was already spent. A pasted document stamped with an older
`credential_epoch` than the authority is refused the same way (`ErrEpochRegressed`): that is a `.bak`
or a saved snapshot, and its token was spent by the refresh that produced the current one. Obtain a
new grant; if the grant is genuinely from another machine, move the authority aside deliberately
first, as for a portal that does not rotate. The login then continues the witness's epoch instead of
restarting at 1 — but only for the chain the witness already names: the pasted grant's refresh token
must have the witness's fingerprint, and the witness epoch must be at least 1 and below the
counter's last value; an exhausted counter is refused (`ErrEpochExhausted`) instead of stored. A
different chain starts at 1, because there is nothing to continue, and the witness is replaced for
it; that is also why its older files are not covered by the old witness.

Nothing in either path prints a token. The output is the URI, the user code, the epoch and the
expiry, and that is safe to paste into an issue.

## After it succeeds

`keryx status --json` is the surface for this: it reads the authority, journal, witness and
quarantine without refreshing or writing, and `keryx status` prints the same snapshot as text. To
avoid reading a witness and authority from different generations during a login, it takes a
non-blocking shared read lock on the existing `auth.lock` when present (it never creates the lock
file); while a writer holds the lock it reports `UNKNOWN` with reason `state_changing` and does not
advise another login. Read `state`, `reason`, `epoch`, `journal_phase` and `access_expires_at` from
the JSON. Status takes the authority from `$HOME` and the state directory from `KERYX_STATE_DIR` /
`XDG_STATE_HOME` independently and does not print either path, so confirm both point at the target
you mean before acting: a leftover `KERYX_STATE_DIR` can pair the live authority with sandbox state.
The raw files say the same thing if you want to check by hand:

```sh
printf 'authority: %s\nstate:     %s\n' \
  "$HOME/.hermes/auth.json" "${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}"
jq '.providers.nous | {credential_epoch, expires_at, scope,
  agent_key_matches_access_token: (.agent_key == .access_token)}' ~/.hermes/auth.json
state=${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}
jq . "$state/credential-epoch"
```

The epoch is one higher than the file it replaced, `agent_key_matches_access_token` is `true` (the
query compares the two instead of printing the bearer), and `expires_at` is the JWT's own `exp`. The
authority also carries a newly minted `credential_chain`, so a 401 already in flight for the replaced
login is forwarded untouched instead of retrying the old request under this login or redeeming its
refresh token. The witness now names the new chain at the new epoch. That
replacement is what makes this page's first row true for `epoch_regressed`: without it, a login over
a restored file would store an epoch below the witness and every later refresh would refuse it.

A login also clears any quarantine left by a terminal refusal: `$state/credential-quarantine.json`
names the rejected refresh token, and until a login replaces the chain `serve` exits 2 at boot (or
returns `503 credential_unavailable` while running) without POSTing that token again. The old grant
stays in `auth.json.bak` for forensics. A successful login removes the quarantine even when its bytes
were unreadable; if it reports that the quarantine could not be removed, the new credential is
stored but the old marker must be moved aside deliberately before serving:

```sh
state=${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}
mv "$state/credential-quarantine.json" "$state/credential-quarantine.json.stale-$(date +%s)"
```

The quarantine has no timer: a terminal refusal that was a misclassification is cleared only by a
new login (or a peer rotation to a different refresh token), not by waiting.

The login must write the witness the daemon reads, so both resolve the state directory the same way:
`KERYX_STATE_DIR`, else `$XDG_STATE_HOME/keryx`, else `~/.local/state/keryx`. If the witness cannot
be written, the command says the credential is stored and usable, and that the witness was not
written; fix the permissions and run it again. The credential itself works — what is missing is the
refusal of a restored `.bak`, which needs a witness to compare against.

**Unset `KERYX_STATE_DIR` first if you ran a drill in this shell.** The drill's override is what keeps
its writes in a sandbox; a leftover export would send this login's witness into that sandbox while the
authority stays real, and the daemon would never see the repair.

## When the witness itself is unreadable

If `credential-epoch` is not JSON, both the daemon and this command refuse, and no command line can
guess what the bytes meant. That is deliberate: the bytes are the evidence of a restore. If you have
just minted a credential and can say the authority in front of you is the current one, move the file
aside deliberately and log in again:

```sh
state=${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}
mv "$state/credential-epoch" "$state/credential-epoch.corrupt-$(date +%s)"
keryx login
```

**When the counter is exhausted instead**, the top value may be the authority's rather than the
witness's. `ErrEpochExhausted` names both because the command cannot tell which one you meant to keep;
check `credential_epoch` in the file and the epoch in the witness, then move whichever is at the top,
one at a time; if both are, a second refusal names the remaining file:

```sh
state=${KERYX_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/keryx}
mv ~/.hermes/auth.json ~/.hermes/auth.json.exhausted-$(date +%s)   # when the authority is at the top
mv "$state/credential-epoch" "$state/credential-epoch.exhausted-$(date +%s)"   # when the witness is
keryx login
```

keryx will not use that file again, and its token may be spent — the top was reached by editing the
counter, so nothing was redeemed at it, but the portal's state is not knowable from here. Only move it
when it is the file whose counter is at the top, and keep it for forensics. The login then writes
epoch 1, or the witness's next epoch when the witness still names the pasted chain.

Moving either file is the decision the program will not make for you; the command only names them.
Moving a *readable* witness with neither corrupt bytes nor an exhausted counter to explain it is how a
spent `.bak` gets posted.

## Proving the paths without a credential

`make login-e2e` runs this page against the stub portal: the device flow through one
`authorization_pending`, the `--paste` row with a JWT whose `exp` must be the stored `expires_at`, the
refusal of a grant with no refresh token, and the two misuse exits. It builds the binary from the
working tree and runs in a `mktemp -d` sandbox, so it mints a fake credential and touches nothing
live.

The unit-level rules are one test each in `internal/cred/login_test.go` and
`internal/cred/device_test.go`; the command's own rows are in `cmd/keryx/login_test.go`.
