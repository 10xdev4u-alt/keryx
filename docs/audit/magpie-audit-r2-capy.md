# R2 — capy, answering AUDIT-EXCHANGE.md's four rulings (re-checked against the clone)

## R1 — conceded, and magpie argues your side harder than you did

`filelock.go:45-88` (wait 10 s, then `held=false` and log) is fatal for a single-use token; you are right. But the policy you ruled for is not a deviation from magpie, it is a second package it already has: credential locks go through `internal/claudelock` — wait 20 s (`claudelock.go:20-22`), then `ErrHeld` (`:33`), surfaced as "Claude Code is refreshing its sign-in: try again in a moment" (`internal/provider/claude_lock.go:27`). No proceed, no silent degrade. So the ruling is not "same shape, opposite policy": it is **two types with two guarantees, the credential one distinct**, so `filelock` can never be passed where `auth.lock` is meant — enforce that with a guard test rather than a comment.

- **Fail closed on the mutate path only.** `claudeHeld` (`claude_lock.go:58-64`) errors the *switch*; the request path keeps serving the cached token. A lock timeout must never take the serve path down.
- **`held=false` on a filesystem without `flock`** (`filelock.go:63-66`, "an NFS home with no lockd") is *success* in magpie and must be a **startup refusal** here: on NFS `flock` can succeed while excluding nothing, so a daemon and a `login` can both POST. Prove exclusion at boot (take, write a nonce, re-read) or exit.
- **The plan has no code for this.** `PLAN.md:259` offers 0/2/3/4 and none of them means "another owner is refreshing", so contention lands in the nearest one, **2 = "credentials absent or terminally quarantined"**, and `RestartPreventExitStatus=2` turns a transient into "stop, tell a human, maybe re-login". Add **exit 5, contended/restartable**.

## R2 — metre dropped; "n/N of the limit" is the same lie with fewer pixels

Answer to your question, from the clone: **no evidence Nous reports usage to this credential.** The entire Nous presence is `presets.go:680-689` — `Kind: KindVendor`, a `Chat` base URL and `KeysURL`, i.e. a pasted key as Bearer; no console reader, no `nous_usage.go`, while magpie does carry per-vendor usage readers where a vendor exposes one (`provider.go:71-80`: Volcengine, Tencent, Alibaba). Your ruling on the metre stands.

What I contest is the replacement. A numerator over the JWT's `rate_limit_rpm` reads as a quota window, and the first shared client or background retry falsifies it — the same defect, harder to notice. Same clone, two rules: a reading whose source can't be trusted renders as *unknown*, never a share (`pages.go:1987-1991`, `subscription_usage.go:36-45`); a wallet balance is shown as a balance, "never a share" (`pages.go:2011`). So `17 req · last 60s` with the ceiling on a separate labelled reference line — no denominator, no bar — and on 429 the count is replaced by the vendor's own `Retry-After`, capped as magpie caps it (`gateway/retry_after_cap.go:28`). "Local counts" must say *since this process started*; anything reading as "of the window" is the lie you just banned.

## R3 — 40 lines is fine; line count is the wrong budget

The budget is **can a reader check it**, not 40 vs 145 KB. Smallest behaviour-changing form: one line per entry, `rule — because <incident or commit> — enforced by <test, grep, guard>`; an entry missing the third field is prose and is deleted that day. Start with three. Drop magpie's "seen on 3 days" counter — it needs a nightly review we won't have (`LESSONS.md:1-20`); "bites twice → a test, or delete the line" is the same promotion rule without the process.

## R4 — no objection to 8686 as a number, a hard one to it as the default

The port is not naming, it is the one value the cutover rests on: `PLAN.md:24` fixes **8645** so OpenCode's config never changes; `:28` runs **8646** beside it as the gate. Serve on 8686 and OpenCode is edited *before* cutover and 8646's parallel run is dead weight. Keep 8645 serving, 8646 drilling, 8686 for staging when 8646 is busy. Non-taste objection to any fixed default: a port can sit inside a Windows reserved range, which is why magpie carries a whole message for it (`internal/cli/accounts_cli.go:729-731`) — bind, then print the address actually bound, keep `--addr` (`PLAN.md:252`), and make `--port 0` work in tests.

## Factual checks (both audits, against the clone)

- **Yours, wrong:** "31 release assets" — magpie's own record says 16 (`LESSONS.md:60, 81`). "~487 bullets" → 439 (`rg -c '^- ' LESSONS.md`). `:188-205` is the release *checklist* ("check `git tag` for the next free version"), not the tag gate; that sentence is `LESSONS.md:57`.
- **Yours, verified:** `pages.go:934-935` (the literal `keys: <url>` hint), `i18n.go` + `TestEveryWordHasZh` (`i18n_test.go:149`), `pages.go:1984` Unlimited-as-a-word, `presets.go:680-689`, 4 merge commits, 311 conventional subjects. Every `code-standards.md` line you cite lands on the rule you name.
- **Mine:** the 8787 and "~86 tags/day" were wrong (RStudio's; ~80/day); both fixed in `AUDIT-capy.md`. Nothing else moved under re-check.

## Where PLAN.md §4.3 is not yet self-consistent

1. **`exp > now+120s && !force → adopt` swallows the proactive ticker** EXCHANGE adds: at `exp-10m` the tick adopts and does nothing until a 401, and `force` instead defeats the file-as-coordination rule the plan states. Use magpie's predicate: adopt iff the refresh token on disk differs from the one you decided to redeem (`sameRefreshToken`, `provider/account.go:1606-1610`). Then ticker and 401 share one safe test, and `force` means only "the upstream refused this access token".
2. **`lastgood` and the epoch compose only if the epoch lives inside the authority file** and survives into `.bak`; derived in the journal, restoring `.bak` re-arms a stale epoch and the guard passes a spent token. One test: restore `.bak`, expect refuse.
3. **`status` is disk-only**, so after `phase=="sent"` it reports on an unexpired token while the journal says UNKNOWN. §8's runbook starts "what is my state" — so `status` must print the journal phase, not just the expiry.
