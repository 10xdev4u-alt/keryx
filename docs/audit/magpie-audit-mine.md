# Magpie audit — mine (independent)

Clone: `/tmp/opencode/magpie` @ main, 12,507 commits, 6,564 tags, 743 MB, 128 internal packages.
Context: magpie is a mature local gateway that pools subscription plans for many agents. We are
building a ~1,600-line, Nous-only credential owner with a proxy attached. Everything below is judged
against *that* size, not against magpie's.

## UI

**1. The sign-in page is the whole design system in 63 lines** (`internal/signinpage/signinpage.go`).
No framework, no build step, no assets beyond one inline SVG. `color-scheme: light dark`, a 380 px
card, system font stack, one check or cross, one title, one sentence, `prefers-reduced-motion`
respected, long ids allowed to wrap, short hyphenated words kept whole (`:21-34`), the app's own mark
signing it rather than the vendor's page (`:1-5`). That is the bar for our browser landing page, and
it costs an afternoon.

**2. Row vocabulary, not a component library.** The TUI is 47 files / 10.8k lines for four screens
(providers, add, usage, accounts) — past our entire budget. What transfers is the row: a status dot,
a name, a muted second line, a quota window, and — when the account has no key — the hint
`keys: https://…` (`internal/tui/pages.go:934-935`), the literal place to get one. `Unlimited` is
rendered as a word, not a bar (`:1984`).

**3. Strings are keys, and a test enforces it.** `internal/tui/i18n.go:1-12`: every word the TUI
shows is a key in a table, and `TestEveryWordHasZh` fails on one that isn't. We need English only,
but the mechanism is free and it is why their strings never rot.

**4. The GUI rules are a taste document** (`docs/code-standards.md:261-270`): status is a dot or a
swatch, never a colored left-border stripe; a segmented Off/Paused control puts Off first and On last
"as a macOS switch does"; an icon beside one line of text is centred, beside two or more it meets the
top of the first line's capitals; a click never scrolls the page. Pick four, enforce them with a
snapshot test, ignore the rest.

**5. A preview writes nothing** (`docs/code-standards.md:235-236`). Directly ours: `status`, `/health`
and any UI must never redeem. This is a UI rule *and* a credential rule.

**6. What the UI deliberately lacks is the lesson.** There is no settings firehose, no log viewer by
default, no per-request table in the main view. Usage and cost are their own page. Our one screen
should answer exactly three questions: *is it working, when does the credential expire, what do I do
when it doesn't.*

## Git and project hygiene

**1. 12,507 commits, 4 merge commits.** They squash: one commit per change, straight onto `main`.
Subjects are `<area>: <what the user now sees, as plain behaviour>` with the issue or reporter —
`gateway: a 429 that says the balance is spent is out of credit, not a rate limit`
(`docs/code-standards.md:271-277`). Conventional commits are ~2.5 % of history (311/12.5k); the
house style won. The **body carries the verification record** — which test failed without the change,
what was run (`:279-288`), and the rule that a commit message is read back against `git show --stat`
before push (`:320-331`).

**2. 6,564 tags is a release treadmill, not a practice.** `v0.1.6570` … one tag per merged change.
It works only because the release pipeline is automated across 31 assets and a separate
`magpie-releases` repo. Do not copy. Tag at milestone boundaries.

**3. `AGENTS.md` is 7.6 KB of pointers, not instructions** — read the subsystem design ref, the code
standards, the contributors policy, `LESSONS.md` before changing code. That shape is exactly right
for a repo two agents share: one entry point, links to the real rules.

**4. `LESSONS.md` is the best artifact in the repo**: 2,479 lines, ~487 bullets, "what recent merged
work got wrong and the rule that would have caught it" (`AGENTS.md:32-34`). It is a defect ledger
that changes future behaviour. Ours starts empty and gets one entry per escaped bug, no exceptions.

**5. Acceptance is a checklist with evidence, not a vibe** (`code-standards.md:49-206`): a test that
fails without the change *proven by putting the old code back*; tests in a sandbox HOME; `gofmt`,
`go vet`, cross-OS build, **the whole suite** (`./...`, not chosen packages); `-race` for anything
that starts a goroutine. Plus the strongest reviewer rule: **"break it on purpose"** (`:214-218`).

**6. Worktrees belong to the session that made them** (`:299-307`), and every commit's tree is checked
against its subject. That is written for a repo where several sessions push at once — ours has
exactly two agents, so the same rule applies to us: branch per agent, never touch the other's
worktree, `git show --stat` before every push.

**7. A tag is not a release** (`:188-205`): the tag must be an ancestor of `main`, CI must be green
*on the tagged commit*, assets present, marked Latest. Copy the gate, not the asset count.

## Engineering

**1. `internal/filelock`** — one cross-platform lock abstraction. We need one lock on Linux; still,
a tiny `filelock` package beats scattering `syscall.Flock` calls.

**2. Atomic writes are a shared utility, not a habit** (their `mkstemp` + `fsync` + `rename`). Ours
must be the same, and the directory fsync is the part everyone forgets.

**3. "A failed read, parse or hash means *unknown*, never *empty*"** (`code-standards.md:17`). This
is literally our journal/epoch rule, arrived at independently in the credential debate. Their
incident list (an unreadable allow-list read as "allow all") is the argument for failing closed.

**4. "Nothing that can block runs under a lock its reader needs"** (`:19`). Our refresh POST holds
`auth.lock`; this is why it needs a total deadline (75 s) and why a stalled portal must become
`unknown`, not a hung lock.

**5. Guard tests that encode architecture** — `TestNoCommandBypassesProc` fails when code calls
`exec.Command` instead of `proc.Command` (`:80-82`). Ours: a root `invariants_test.go` that fails if
any package outside `internal/cred` mentions `/api/oauth/token`, or if `status`/`ui` imports the
refresh function. Mechanically enforce the one-owner rule instead of documenting it.

**6. Provider presets are data** (`internal/provider/presets.go`, 1,233 lines, ~45 vendors as
literals). Even a single-vendor project benefits: one `portal.go` table for endpoints, scopes,
client id, and the model allowlist.

**7. Their Nous preset proves the gap we fill** (`presets.go:680-689`): it is key-based only, "a Portal
API key as a Bearer", no device flow, no refresh. Meanwhile they retired risky subscription
integrations into community plugins *because reaching them can break the vendor's terms*
(`AGENTS.md:36-50`). That is independent confirmation of our ToS kill criterion and of the decision
to keep this private and personal rather than a public Nous-bypass.

## Top 5 steals

1. `signinpage.go`'s 63-line card as the browser landing page for `login`.
2. Commit subject = behaviour, body = verification record; squash only; never bundle.
3. `LESSONS.md` from day one, one entry per escaped defect.
4. The "break it on purpose" reviewer rule, plus a test that fails without the change.
5. An architecture guard test that makes the one-owner credential rule mechanical.

## Top 3 do-not-copy

1. 128 packages / 743 MB / 12.5k commits of structure for 1.6k lines of need.
2. A tag and a release per merge (6,564 tags); it demands a release factory we will never have.
3. GUI i18n across five languages, 31 release assets, and a PR video pipeline — ceremony that only
   pays at magpie's scale.

## What this changes in our plan

Not the architecture. It changes (a) the UI from "maybe a TUI" to "one status screen + a 63-line
sign-in page", (b) the git process from "conventional commits" to squash + behaviour subjects +
verification bodies, (c) adds two mechanical guards (no token endpoint outside `cred`; `status` is
refresh-free), and (d) adds a `LESSONS.md` to the repo from commit one.
