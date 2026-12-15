# AUDIT — capy, on yetone/magpie @ 631c34574 (12,507 commits, 6,564 tags)

Read-only: TUI, GUI assets, CLI, signinpage, docs, .github, git history, the small `internal/*` packages. Written before
opening `/tmp/opencode/nous-go/PLAN.md`. Nothing built or run.

## UI

- **Header = identity plus numbered pages**, so keys are discoverable without a menu: `◉ magpie  1 agents  2 providers 3 routing  4 usage  5 sessions  6 library`, current one as a pill (`internal/tui/tui.go:991-1016`, list `internal/tui/pages.go:43`).
- **Body: aligned rows, not cards.** One object per line, columns measured per frame (`pages.go:1116-1150`). A provider row is `name · id · state · N models · notes`, and *state* is the whole health model: `● masked-key` / `● account` / `○ switched off` / `○ <user> is signed out` / `○ no key` / `○ needs a project` (`pages.go:1070-1100`). Filled circle = usable; hollow = not, and the words say why. Secrets never print: `KeyShown` returns the user's name else `Mask(key)` (`internal/provider/keys.go:184-189`), drawn as `sk-d…0000` (`site/public/img/providers-light.png`). A failed model list is a trailing red clause on the same row — `couldn't list its models: %s` (`pages.go:1115`) — never a modal.
- **Footer lists only the keys live on this page**, regenerated per page and per mode: `↑↓ provider ↵ models e key w address a add t test b balances d remove 1–6 pages` (`tui.go:912-915`, pickers/ask/group each their own, `tui.go:918-980`).
- **One status line** between body and footer, precedence-ordered: `✓` success, `✗` failure, `… syncing model catalog`, else `● gateway 127.0.0.1:3425 · served while magpie tui is open` (`tui.go:961-972`, `internal/tui/gateway.go:97-105`).
- **Usage page order is the opinion** (`pages.go:1729-1776`): period pills → **quota lines above the totals** ("am I about to run out" outranks "what did I spend") → one totals line (`23M tokens · 705 calls · $76.59`, plus `unpriced`, `errors`, `answered on a retry`) → braille sparkline ` ▁▂▃▄▅▆▇█` (`pages.go:1727`) → agents/models tables cut to fit, overflow as `and N more · magpie usage` (`pages.go:1846-1848`).
- **Quota cells are the single most transferable idea** (`pages.go:1982-2040`): 8-cell meter `███░░░░░ 37% used`, red at ≥90%, then `↻ 14:00 (in 3h)`. `Unlimited` is a word; a wallet balance is never a percentage (`pages.go:2011`); a window whose reset passed unread says `reset 14:00, not read since` — **unknown renders as unknown, never "100% left"** (`pages.go:1987-1991`; model at `internal/provider/subscription_usage.go:36-45`).
- **Empty states are instructions**: `no providers yet · a adds one` (`pages.go:1062`); `no calls in this time · route an agent through magpie and its usage shows up here` (`pages.go:1752`).
- **Sign-in** (CLI): print URL faintly → `and confirm the code XXXX` → `Paste the code the page shows here` → `✓ <who> is already listed — its sign-in was renewed` (`internal/cli/accounts_cli.go:705-760`). Landing page is magpie's own 380px card, check or cross, light/dark by media query, no vendor branding — "never the vendor's *return to the CLI*" (`internal/signinpage/signinpage.go:1-5, 38-62`).
- **GUI onboarding is state-derived, not remembered**: "three steps, each ticked from what is so" (`internal/gui/assets/app.js:1887`); the card disappears once the state satisfies it (`app.js:1908-1912`); step 3 is labelled optional. Look: neutral white, one accent, period tabs, big-number tiles, one bar chart (`site/public/img/usage-light.png`).
- **Deliberately absent**: splash, logo wall, avatars, any chart the terminal can't draw, raw error dumps. Vendor text is truncated (`pages.go:1929`) and framed through `termsafe` so a vendor's words can never drive the terminal (`tui.go:997-999`).

**Composite for our one screen**, in magpie's order, cut to a single credential:

```
◉ nous    portal · 1 credential · ● valid 42m        gateway 127.0.0.1:8787 · 1 client
─────────────────────────────────────────────────────────────────────────────────────
account   simon@…        ● signed in        plan Plus     renews 12-28 (auto)
quota     requests  ███░░░░░ 37% used   ↻ 14:00 (in 3h)
          tokens    ██████░░ 78% used   ↻ 12-28
usage     today 1.2M tok · 41 calls · 0 errors     7 days …
log       14:02  401 from portal · refreshed, retried once · ok
          13:40  429 from portal · passed to the client as-is
─────────────────────────────────────────────────────────────────────────────────────
↑↓ move  r refresh now  q quit            OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```
i.e. state, then quota, then usage, then the last two or three *events* — and the exact env line a client needs, on
screen, always (the GUI does the equivalent: a new user's first view is the guide alone, "a step at a time rather than
every agent at once", `app.js:2979-2982`). A read-only web page should be this list and nothing else: same rows, same
order, no forms.

## GIT

- **Everything is agent-written and says so**: "magpie's code is written, reviewed, merged and released by agents" (`LESSONS.md:4-5`). Public PRs are refused — "This repository doesn't take pull requests" (`README.md:305`). No `CODEOWNERS`, `CONTRIBUTING.md` or `CHANGELOG.md` (verified absent). Consistent, not sloppy: one owner, no reviewer to route to, so the rules live in files agents read.
- **`AGENTS.md` (7.7 KB) is a router, not a manual** (`AGENTS.md:1-20`): read the subsystem page, the code standards, `LESSONS.md`, the contributor harm list, then work. The rest records *decisions with dates and the owner's own words* ("正在使用的继续正常，加个提示，新用户不让下载", 11-15, `AGENTS.md:84`) so an agent stops re-litigating a settled call.
- **`LESSONS.md` is the engine** (145 KB): a nightly review of the day's commits; each lesson is rule → why → evidence with commit hashes, a "Seen" day-count, and **promotion**: seen on 3+ days it moves into `docs/code-standards.md` (`LESSONS.md:1-20`). It opens with `<!-- reviewed-through: <sha> -->` so staleness is visible (`LESSONS.md:1`).
- **`docs/code-standards.md`** is where those land, each rule carrying a commit hash as proof: "a fix reaches every sibling of the bug", "a failed read means unknown, never empty", "a size budget is met, not raised". It ends in numbered acceptance criteria — a test that fails without the change, sandboxed tests, `gofmt -l` + `go vet` for linux/windows/nogui, and "run `./...`, not the packages you think you touched" (`docs/code-standards.md:49-60`).
- **Commit subject grammar**: `<area>: <what the user now sees>`, lowercase, no `feat:`/`fix:`, no "this commit". Over 400 subjects: `gateway` ×113, `gui` ×56, `agent` ×21, `usage` ×20, `provider` ×20 (`git log --pretty='%s' -400 | awk '{print $1}' | sort | uniq -c`). E.g. `usage: Set price… shows and keeps the linked model's cache prices`; `provider: a fetched list is kept fresh every 6h, so a model the vendor took off stops being served`. The area vocabulary is small and reused.
- **Commit bodies are evidence files**, routinely 30-60 lines: the user report verbatim with attribution (`StudyingPython on X: …`), what changed, what did **not** change ("Prices users already typed are shown and saved as they are"), then three sections — `Test:` with counts, `Broken by hand:` (the mutation that made the new test red), `Not tried:` naming every suite and platform not covered (`git log -1 631c34574`). `Not tried:` is the highest-value habit in the repo.
- **Tags**: 6,564 lightweight tags `v0.1.1 → v0.1.6570` in 82 days (~80/day; `v0.1.1` dated 2026-09-24), and **0 untagged commits** (`git rev-list HEAD --not $(git for-each-ref --format='%(objectname)' refs/tags) --count` → 0). A tag marks a green build and is explicitly *not* a release (`LESSONS.md:57`). `release.yml:1-8` hands off to `yetone/magpie-releases` — "the signing secrets live only there" — then copies the finished release back so this repo's Releases page isn't empty.
- **CI gates the tag, not the merge**: `test.yml:3-16` runs on every push to `main` over ubuntu + windows + macos×4 shards + race, and `cancel-in-progress` is **false on main** so "a release waits for a green run, and one cancelled by every next push left none to wait for" (`test.yml:9-13`).
- **Not ceremony**: 19 subsystem reference pages that must be updated in the same change, with PR prose stating before/after per subsystem (`docs/subsystems/README.md:31-36`) — it pays because the next agent task starts from a written contract.
- **Actually ceremony** (size-driven, not principle): 9 workflows, a `channels` branch, notes-mirror, three Docker jobs, a private-patch contributors page. All serve 100k users and a signing pipeline.
- **The issue template is a triage form, and only two labels exist**: version, surface (GUI/TUI/CLI/gateway-only), OS, agent→provider→model, steps, expected — all required, plus "Paste the exact error. Remove keys and tokens first" (`.github/ISSUE_TEMPLATE/bug_report.yml:1-52`; `labels: [bug]` / `[enhancement]` are the whole taxonomy). Boring, and it makes every report reproducible without a conversation.

## ENGINEERING

- **`internal/filelock`** (`filelock.go:1-6, 45-88`): advisory `flock` on `<file>.lock`, wait 10 s, then **proceed without the lock and log** rather than deadlock; a path that once timed out is remembered and its next wait cut to 200 ms (`filelock.go:26-34`), because a wedged `caller-keys.json.lock` kept blanking a TUI 20× in a row (#9274). Locked beside the file, not on it, since the file is replaced by rename; `Mutex.Locked` re-reads after taking the lock.
- **`internal/edit.WriteAtomic` + `internal/steady`** (`edit/file.go:150-156`; `steady/steady.go:1-8`): temp in the same dir, fsync, rename, reap stale temps. Windows taken seriously — a file being renamed over is briefly *absent*, so reads retry up to 500 ms instead of reporting "no accounts".
- **`internal/lastgood`** (`lastgood.go:1-12`): before each write keep the current file as `.bak` when valid, else copy it aside as `.bad-<time>`; a read of an invalid file returns the `.bak` and says so. Origin is concrete: a crash left `logins.json` full-length and zeroed (#1505), magpie read "no accounts", and the next write made it permanent. `settings.Save` refuses to overwrite a hand-edited file that doesn't parse (`settings.go:3884-3893`).
- **The read contract as a rule**: `LoadChecked` — "a failed read is unknown, never empty … which a caller guarding something with a setting (the gateway's allow list) must not take for the user's own" (`settings.go:2862-2877`), with tests (`lastgood_test.go:TestZeroedFileWithoutBackupIsUnknown`).
- **Credential rotation — our exact problem** (`internal/provider/account.go:1611-1630`): a refresh already sent is waited for under `context.WithoutCancel(ctx)` + 30 s, because "OpenAI rotates the refresh token as it answers, and an answer dropped leaves magpie holding the spent one, which the next refresh is refused for (`refresh_token_reused`)". The response *is* the credential: never cancel it, persist it first.
- **Don't fight the vendor's own lock** (`internal/provider/claude_lock.go:1-25`): before writing another app's credential, take *that app's* locks in *that app's* order, stale after *that app's* timeout — otherwise you cache a pre-refresh token and sign the account out (#4532).
- **Keep-alive for an idle credential** (`internal/provider/keepalive.go:1-20, 40-52`): renew every 8 days (Codex's own interval), **one per hour**, never all at once, and back off 6 h after a failure so one stuck account can't eat the loop.
- **Egress**: `internal/netguard` is one `Public(addr)` predicate (`netguard.go:1-8`) — loopback, RFC 1918, CGNAT/Tailscale, link-local (169.254.169.254), documentation, benchmarking/fake-IP, Teredo, NAT64, ULA, IPv4-mapped — used by every caller fetching a URL the user didn't type. `internal/egress` keeps "where am I coming out" (OK/Unsupported/Unknown) out of the request path, and a failed lookup is `Unknown`, which "neither warns nor holds".
- **Failure triage as a table**: `gateway/fallback.go:2665-2720` `retryable(status, body)` decides *whose* fault a failure is — overflow is the request's (tell the agent), 451 is the vendor's, credit means try another account, TUI-quoted text is the same everywhere. With one credential it collapses to: 401 → refresh, retry once, else surface the vendor's words.
- **Throttling that cannot lock the owner out** (`gateway/auththrottle.go:1-20`): one shared token bucket for *failed remote* keys only; valid keys and this machine bypass it.
- **One save path for every surface** (`internal/settingsapi/settingsapi.go:1-6`): the page's handler and `magpie settings` both go through `Apply`, with `Keys` a checked list so no field is settable from one surface only (`TestKeysAreWhatTheSaveWrites`).
- **Defaults are derived, never stored twice**: `normal()` fills every empty field at write time and `settleDock()` at read time (`settings.go:2892, 3927`), so a settings file only ever holds what the user actually chose, and a new default reaches existing users without a migration.
- **Test layout**: beside the code, 6,704 `_test.go` to 2,710 `.go`, named as sentences (`TestLockStuckHolderWaitedOutOnce`). **Repo-wide guards sit in package `main` at the root**: `lean_test.go:21` parses the Makefile to prove every build is lean; `main_test.go:13` holds `THIRD_PARTY_NOTICES` to the pinned dependency; `lazyre_test.go:12` forbids package-level `regexp.MustCompile` because every init runs on every launch. `internal/testenv` gives each package a temp HOME, `USERPROFILE`, `XDG_*`, `APPDATA`, cleared agent env and failing PATH stand-ins (`testenv.go:1-12`).

## TOP 5 STEALS

1. **Row grammar**: `name · id · ●/○ state · "N models" · muted notes`, hollow circle always paired with the reason in words, secret as `Mask()`, failure as a trailing red clause on the same line (`pages.go:1070-1124`). With one credential that row *is* the app.
2. **Meter + "how long until"**, with `Unlimited` and wallet balances as words and an explicit *not read since* state (`pages.go:1982-2040`). Never render unknown as 100%.
3. **`lastgood` + `WriteAtomic` + `filelock`** on the single credential file — three small packages, ~400 lines, the difference between "signed out" and "a crash ate my refresh token".
4. **Refresh under `WithoutCancel`, persist the answer before anything else** (`account.go:1611-1630`), and take the vendor's own lock when it shares the file (`claude_lock.go`).
5. **Commit body with `Test:` / `Broken by hand:` / `Not tried:`, subject as `<area>: <what the user sees>`** — in an agent-run repo this is the only review that happens, and `Not tried:` is what stops a later reader trusting a claim nobody checked.

## TOP 3 DO-NOT-COPY

1. **`LESSONS.md` as a mandatory pre-read**: 2,479 lines / 145 KB, required at `AGENTS.md:22`. It works at 137 commits/day with a nightly review behind it; at 1,600 lines it is pure tax. Keep the shape (rule → why → evidence → seen-count, promote at 3) in ~40 lines with commit citations.
2. **Tag-per-green-build (6,564 tags, ~80/day) plus a signing repo, channels branch, notes mirror and four publish workflows.** All of it exists to self-update a notarised desktop app. For a loopback daemon: tag real releases, build in one workflow.
3. **The provider god-struct**: `provider.Provider` is a **954-line struct with ~155 exported fields** (`provider.go:53-1006`), and `account.go` beside it is 2,467 lines of per-vendor branches. For *one* provider, write one concrete client with `Refresh()` and typed errors — every "just in case" field is an untested branch.
