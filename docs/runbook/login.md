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
| `absent` — no `providers.nous` | log in |
| `quarantined` — a terminal code from the portal | log in, and keep the old file for forensics |
| `unknown` — journal `sent`, no answer | **wait.** Serve the unexpired token. Log in only after `access_expires_at` has passed |
| `epoch_regressed` — the authority is older than the witness | log in; the restored file is spent |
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
| `2` | refused: the human denied it, the code expired, the grant has no refresh token or no usable expiry, or the authority on disk cannot be read. Nothing was written |
| `4` | misuse: a non-https portal, or `--drill` without a loopback portal and a throwaway sandbox |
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

A whole `auth.json` is accepted too — the `providers` key is what decides, so a document with other
providers keeps them. The expiry is taken from `expires_at`, else the access token's own `exp` claim,
else `now+expires_in`. A grant with none of the three is refused rather than given an invented
lifetime. A grant whose `scope` is present and does not include `inference:invoke` is refused: it
would be stored and could not serve.

Nothing in either path prints a token. The output is the URI, the user code, the epoch and the
expiry, and that is safe to paste into an issue.

## After it succeeds

```sh
keryx status --json
```

The epoch is one higher than the file it replaced, `agent_key` mirrors the access token, and
`expires_at` is the JWT's own `exp`. The witness outside the authority still names the old chain;
the next refresh replaces it, because a login does not know the daemon's state directory and must not
invent one.

## Proving the paths without a credential

`make login-e2e` runs this page against the stub portal: the device flow through one
`authorization_pending`, the `--paste` row with a JWT whose `exp` must be the stored `expires_at`, the
refusal of a grant with no refresh token, and the two misuse exits. It builds the binary from the
working tree and runs in a `mktemp -d` sandbox, so it mints a fake credential and touches nothing
live.

The unit-level rules are one test each in `internal/cred/login_test.go` and
`internal/cred/device_test.go`; the command's own rows are in `cmd/keryx/login_test.go`.
