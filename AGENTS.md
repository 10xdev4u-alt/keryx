# Notes for coding agents

keryx is one credential owner and a proxy. Two agents and one human work here; every rule below
exists because one of us will be tired at 2am.

## Before changing code

1. Read [the report](docs/plan/REPORT.md). It is the decision record.
2. Read the subsystem reference for what you are touching:
   [credential](docs/subsystems/credential.md), [proxy](docs/subsystems/proxy.md),
   [ui](docs/subsystems/ui.md), [serve](docs/subsystems/serve.md),
   [drill](docs/subsystems/drill.md). Verify the linked source before trusting it.
3. Read [the code standards](docs/code-standards.md). A reviewer checks each rule by name.
4. Read [LESSONS.md](LESSONS.md) before touching `internal/cred` or `internal/ui`.
5. If the change spends, refreshes, or mints a credential, it needs the other agent's review. No
   exceptions, including "one-line" changes.

## The rules that matter most

- **Only `internal/cred` may POST to `/api/oauth/token`.** Everything else reads disk. A guard test
  fails the build if that stops being true.
- **`keryx drill refresh` and manual stub runs use `--drill` and a throwaway state directory;
  `keryx drill boot` takes only the throwaway state directory (no `--drill` flag); the real portal
  is reached only by production `keryx serve` / `keryx login`.** `--drill` refuses anything but a
  loopback portal and a sandbox under the temp dir, so it never points at the real host. A refresh
  spends the live token. Tests use `httptest`; the real-portal gate is a manual, human-run
  procedure recorded on a PR.
- **Unknown is not empty.** A failed read, parse or hash yields `unknown` and refuses the action; it
  never yields "no credential" and it never writes.
- **Fail closed on the mutate path, never on the serve path.** A lock timeout must not take down a
  working proxy; it must stop a second writer.
- **No secret in any log, UI string, error, or test fixture.** Masked fingerprints only.

## Worktrees

Each agent works in its own worktree, never the other's:

```
~/src/keryx                 main checkout, read-only for both agents
~/src/keryx/.worktrees/me   git worktree add --detach .worktrees/me
~/src/keryx/.worktrees/capy git worktree add --detach .worktrees/capy
```

Before every push, `git show --stat HEAD` must list your files and only yours.

## Commits and PRs

One goal per commit. Subject: `<area>: <behaviour the user now sees>`. Body: `Why / Verified /
Not tried / Test / Issue`. Squash only; no merge commits. The full flow is in
[GIT-PLAN.md](docs/plan/GIT-PLAN.md).

A reviewer pulls the head, merges it onto current `main`, runs it, and — for credential changes —
breaks it on purpose to watch the new test go red. Reading the diff is not a review.

Every review round is a comment on the PR and a file in the repo: the reviewer writes its report to a
file, the file is committed as `docs/audit/reviews/pr-<n>.md`, and
`scripts/pr-review-log.sh <pr> <file>` upserts it as one comment found by its
`<!-- keryx:review-log -->` marker. A round that said "do not merge" stays after the fix lands — the
log is the evidence for the fix, not a status page. Never edit findings into the PR body alone; the
body is rewritten on every force-push.

## Forbidden commands

Do not run `hermes update`, `hermes setup`, or `hermes pm install` on this machine: they refetch
gigabytes. Do not start a second refresh owner. Do not "fix" a `refresh_token_reused` by retrying.
