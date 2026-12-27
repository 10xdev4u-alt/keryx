# Code standards

Adapted from magpie's `docs/code-standards.md` (MIT) to a repository of ~1,600 lines and two agents.
A reviewer checks each rule and names it in a comment. "It works" is not a rule.

## What a change contains

| Rule | What a reviewer looks at |
|---|---|
| A change does only what its goal needs. | Every behaviour change has a reason. Unrelated refactors, features and policy changes get their own PR. |
| A fix covers exactly the cases it means to. | Which cases change, and which neighbours stay the same. Different errors are not handled as one. |
| A change holds on the whole path. | Follow it from input to end result: callers, state, side effects. One correct function does not make the operation correct. |
| A fix reaches every sibling of the bug. | Grep the same pattern. If the bug is in the refresh, check login and boot. |
| A failed read, parse or hash is **unknown**, never empty. | Nothing may turn "I could not tell" into "there is nothing" and then write that conclusion. |
| Nothing that can block runs under a lock its reader needs. | The refresh POST holds `auth.lock`; it has a total deadline, and a stalled portal becomes `unknown`, not a hung lock. |

## Tests

| Rule | What a reviewer looks at |
|---|---|
| A test proves the change. | Put the old code back and run it: the new test must fail, and the failure message must say what it expected. Record what it printed. |
| Tests call the code the way users do. | No test that would still pass if every imported function returned zero. Assert a literal expected value. |
| A sandbox HOME for every credential test. | `t.Setenv("HOME", t.TempDir())`; never read or write the real `~/.hermes` or `~/.local/state`. |
| No network in tests. | `httptest`; the real portal is a manual drill, never CI. |
| `-race` for anything that starts a goroutine. | The refresh guard, the proxy write loop, the watcher. |

## Acceptance

A change is ready when all of these are true, and the PR says so:

1. `gofmt -l .` prints nothing; `go vet ./...` is clean.
2. `go test ./...` passes in full, not a chosen package.
3. `go test -race ./...` passes if the change starts or shares a goroutine.
4. `GOOS=darwin GOARCH=arm64 go build ./...` and `GOOS=windows go build ./...` compile.
5. `go mod tidy` produces no diff.
6. The test that fails without the change is named, with its output.
7. `Not tried:` lists what was not run, and why.
8. No secret, token, prompt, or body appears in a log, error, fixture, or UI string.
9. For `internal/cred`: a second agent reviewed it, ran it, and broke it on purpose.

## Review

| Rule | What a reviewer does |
|---|---|
| Pull the head, merge onto current `main`, run it. | Reading a diff is not a review. |
| **Break it on purpose.** | Revert the fix, corrupt the journal, restore the `.bak`, kill the process mid-write. The new test goes red, and the runbook still tells the truth. |
| Check the commit message against `git show --stat`. | The subject names the behaviour; the body's claims match the files. |
| A tag is not a release. | The tag is an ancestor of `main`, CI is green on the tagged commit, assets are attached, and it is marked Latest. |

## Credential rules

| Rule | Why |
|---|---|
| Only `internal/cred` may reference `/api/oauth/token`. | One owner. Enforced by the one-owner guard (`internal/guard`, run in CI as `go test -v ./internal/guard`). |
| `status`, `/health`, `watch`, `ui` never refresh. | A status surface that redeems is how this problem started. Enforced by the guard and `TestStatusImportsNoRefresh`. |
| The journal is durable **before** the POST. | The only unrecoverable window is `recv() → journal write`. Never widen it. |
| Adopt iff the refresh token on disk differs from the one this refresh was requested with. | The file is the coordination point. Expiry is not evidence. |
| The epoch lives inside `providers.nous`. | It must be restored by the same backup that restores the credential. |
| 428, or a 403 without `error` and without `x-vercel-mitigated`, stops the design. | These are kill criteria, not retryable errors. |

## Go style

- Small files by feature, not by kind; 400 lines is the norm, 800 the ceiling.
- No interface with one implementation. No config file. No cache layer. No metrics.
- Errors carry what failed and what to do; `fmt.Errorf("…: %w", err)` at boundaries.
- Context first; never store a context in a struct.
- Immutable by default: return new values, do not mutate shared structs.
- Comments say **why**, at the level a reader needs to not re-derive the decision. Cite `file:line`
  when the reason lives in someone else's source.

## Documentation

- A behaviour change updates the subsystem reference in the same PR.
- `docs/plan/` is the historical record; do not edit it to match today's code. Supersede with an ADR.
- An ADR is immutable. A change is a new ADR that names the one it replaces.
