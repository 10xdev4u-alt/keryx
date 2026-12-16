# Git plan — Keryx

The repo is the product's memory. This document is how two agents and one human work in it without
stepping on each other, and how each change leaves evidence behind.

Repo: `github.com/10xdev4u-alt/keryx` (private). Module path `github.com/10xdev4u-alt/keryx`.
Binary `keryx`. Default port **8686**.

## 0. Name and port

- **Keryx** (κῆρυξ, "herald") — the role Hermes played: the one who carries the message and is
  trusted with it. Not a Hermes fork, not a Nous trademark, and it does not read as a knock-off.
- Alternative if you want the friendlier register: **Wren** (small, loud, everywhere) or **Siskin**.
  Renaming later is mechanical: `git mv` nothing — module path, binary, unit name, one sed.
- **Port 8686**, verified free. Visually distinct from Hermes's 8645, no IANA service, easy to say,
  and adjacent enough that nobody wonders what it is. Override with `--addr`.

## 1. Branches and worktrees

Trunk-based, squash only. `main` is protected (PR + 1 review + green CI + linear history).

```
main                          always green, always releasable
agent/me/<issue>-<slug>       the human-operated agent (me)
agent/capy/<issue>-<slug>     the second agent
spike/<slug>                  throwaway; never merges, deleted after the answer
```

Each agent works in its own worktree, never the other's:

```
~/src/keryx                          main checkout, read-only for both agents
~/src/keryx/.worktrees/me            git worktree add --detach .worktrees/me
~/src/keryx/.worktrees/capy          git worktree add --detach .worktrees/capy
```

Rule, written in AGENTS.md: *a worktree belongs to the session that made it; never check out,
commit from or clean another's.* Before every push: `git show --stat HEAD` lists your files and only
yours.

## 2. Commits

One goal per commit. Subject names the area and the behaviour, in a sentence — not a type prefix:

```
cred: a failed journal read is unknown, never "no credential"
proxy: a 401 whose peer already rotated retries without a refresh
ui: UNKNOWN says the deadline and forbids an early re-login
login: a pasted device code finishes the same flow as the browser
```

Body (required, even for one-liners):

```
Why: what was wrong and for whom.
Verified: the commands run and their result.
Test: <name> fails without this change (say what it printed).
Issue: #12
```

Conventional-commit prefixes are not used; magpie's 12.5k commits show the house style survives
better than the taxonomy (311 conventional subjects in 12.5k). `revert:` is the only prefix.

## 3. Issues

Four templates in `.github/ISSUE_TEMPLATE/`:

- `bug.yml` — what happened, expected, `keryx status --json`, version, state (`journal_phase`,
  `epoch`, `access_expires_at`), and **the forbidden action** if any.
- `task.yml` — goal, acceptance test, files it may touch, risk label.
- `adr.yml` — the decision, the options, the evidence, the kill criterion.
- `config.yml` — links to the runbook and discussions off.

Labels (create once, then they mean something):

| Group | Labels |
|---|---|
| kind | `kind/bug` `kind/feature` `kind/task` `kind/adr` `kind/drill` |
| area | `area/cred` `area/proxy` `area/login` `area/ui` `area/docs` `area/ci` |
| risk | `risk/credential` `risk/security` `risk/compat` (any of these requires the other agent's review) |
| state | `state/blocked` `state/needs-human` `state/needs-review` |
| owner | `agent/me` `agent/capy` |

Milestones are the only roadmap: an issue without one is a thought, not work.

## 4. Milestones

| Milestone | Exit criterion |
|---|---|
| **M0 Foundations** | repo, CI, templates, labels, board, ADR-0001..0003 merged; stub portal builds and rotates |
| **M1 Credential core** | journal state machine + single-flight pass the four SIGKILL drills against the stub |
| **M2 Login** | device flow + `--paste` complete against the stub; value assertions pass |
| **M3 Proxy** | streaming, gating, 401 retry, `[DONE]` shim; race test green |
| **M4 UI + hardening** | `status`/`watch`/sign-in page per UI.md; systemd hardening; `/health` |
| **M5 Cutover** | two forced rotations with fingerprint match on 8686; OpenCode on 8686; Hermes stopped |
| **M6 Decommission** | 30 days clean; `~/.hermes` removed; runbook proves re-login without it |

## 5. The board

One GitHub Project, columns: **Backlog → Ready → In progress → In review → Blocked → Done**.
Automation: an issue moves to In progress when a branch names it, to In review when a PR opens,
to Done when the PR merges. Nothing on the board that is not an issue.

## 6. PR flow (both directions)

1. Branch from `main`, open a **draft** PR early; the description is filled by the template.
2. CI green, then mark ready. The other agent reviews.
3. Reviewer **pulls the head, merges it onto current main, and runs it** — reading the diff is not a
   review. For credential changes, the reviewer also **breaks it on purpose** (revert the fix, or
   corrupt the journal) and confirms the new test goes red.
4. Reviewer comments the record: head SHA, commands run, what printed. Then squash-merge with
   `gh pr merge --squash --match-head-commit <reviewed sha>`.

   The comment is not optional and not edited into the PR body: the body is rewritten on every
   force-push, so a body-only record loses the rounds that found the surviving bug. The reviewer
   writes its report to a file (`.review/<round>.md` in its own checkout), that file is copied to
   `docs/audit/reviews/pr-<n>.md` and committed, and `scripts/pr-review-log.sh <pr> <file>` upserts it
   as **one** comment per PR — found again by its `<!-- keryx:review-log -->` marker, edited in place,
   so six rounds read as one log instead of six comments. A round that says "do not merge" is kept
   after the fix lands; the log is the evidence for the fix, not a status page.
5. Branch deleted; issue closed by the merge; `LESSONS.md` gets an entry if anything escaped.

PR template sections: **What / Why / Risk / Verification record / Test that fails without / Rollback
/ Closes #**.

## 7. CI

One workflow, three jobs, fast enough to run on every push:

| Job | Runs |
|---|---|
| `test` | `gofmt -l`, `go vet ./...`, `go test -race ./...`, `go mod tidy` diff |
| `build` | `GOOS=linux GOARCH=amd64`, `GOOS=darwin GOARCH=arm64`, `GOOS=windows` (compile only) |
| `guards` | `invariants_test.go` (no token endpoint outside `cred`; UI packages stay read-only), `go test ./... -run Invariant` |

No network in tests. The stub portal is `httptest`. The real-portal gate is a manual drill, recorded
on the PR — CI never touches the credential.

## 8. Releases

Tags at milestone boundaries, not per merge: `v0.1.0` at M1, `v0.2.0` at M2, `v0.3.0` at M3,
`v0.4.0` at M4, `v1.0.0` when M5 holds and one real 30-day cycle has passed.

Gate, copied from magpie's (their `code-standards.md:180-205`): the tag is an ancestor of `main`,
CI is green **on the tagged commit**, the binary and checksums are attached, and the release is
marked Latest. A tag is not a release.

## 9. Documents in the repo

| File | Purpose |
|---|---|
| `README.md` | what it is, why it exists, 10-line quick start, the runbook link |
| `AGENTS.md` | pointers only: design refs, code standards, lessons, worktree rule |
| `LESSONS.md` | one entry per escaped defect: what happened, the rule that catches it |
| `docs/code-standards.md` | ~120 lines adapted from magpie: change, tests, acceptance, review, Go |
| `docs/subsystems/credential.md` | the truth model and the state machine, linkable by line |
| `docs/subsystems/proxy.md` | HTTP contract and header policy |
| `docs/subsystems/ui.md` | the surfaces and the rules |
| `docs/runbook.md` | the 2am page: six states, exact commands, forbidden actions |
| `docs/adr/` | 0001 Go over Zig/Rust; 0002 auth.json is the authority; 0003 the refresh journal; 0004 no anonymous tier; 0005 squash commits; 0006 UI scope |
| `CHANGELOG.md` | generated from squash subjects at tag time |

ADRs are immutable; a change is a new ADR that supersedes the old one.

## 10. The team

| Role | Who | Job |
|---|---|---|
| implementer | me | branches `agent/me/*`, tests first, PR bodies with evidence |
| independent reviewer | Capy | reviews every `risk/credential` PR, runs the "break it on purpose" step, implements disjoint issues on `agent/capy/*` |
| human | you | picks names, approves cutover, runs the one real device login, says stop |

Two agents reviewing each other is the point: the credential bug that matters is the one its author
cannot see. Every rule above exists because one of us will be tired at 2am.

## 11. Seed issues (M0–M1, ~20 of ~45 planned)

Written in full when the milestone opens; titles fixed now so the board is honest.

**M0** — 1. repo + CI + templates + labels + board · 2. AGENTS/LESSONS/code-standards ·
3. ADR-0001..0003 · 4. stub portal (rotates, rejects reuse, hang-after-rotate, counts POSTs) ·
5. `invariants_test.go` skeleton · 6. Makefile (`test`, `race`, `drill`, `release`).

**M1** — 7. store read/parse with unknown-not-empty · 8. atomic authority write (+dir fsync) ·
9. derived pool row repair · 10. epoch monotonicity · 11. journal `sent`/`answered` with dir fsync ·
12. boot reconciliation (4 cases) · 13. single-flight refresh · 14. adopt-peer-rotation ·
15. classification table (`x-vercel-mitigated`, no-error 401/403) · 16. total deadline 75 s ·
17. drill: SIGKILL before connect · 18. after `sent` · 19. after `answered` · 20. mid-write ·
21. positive control (exactly one POST, second refresh uses rotated token).

**M2–M5** are listed in the plan's phases (§12) and will be filed at M1 close, with acceptance from
PLAN.md §9 rather than restated here.
