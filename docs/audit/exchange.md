# Audit exchange — what each of us caught, and the four rulings

Read both: `AUDIT-mine.md` (me), `AUDIT-capy.md` (Capy, 81 lines, cited to line). No flattery; this
is the reconciliation that feeds the plan.

## What Capy caught that I missed

1. **The row grammar is the app.** Its `internal/tui/pages.go:1070-1124` reading — `name · id ·
   ●/○ state · N models · muted note`, hollow circle always paired with the reason *in words*, a
   failure as a trailing clause on the same line, secret as `Mask()` — is better than my "status dot
   and a muted second line". With one credential, that row *is* the UI.
2. **`lastgood` (`internal/lastgood/lastgood.go:1-12`).** Before writing the credential, keep the
   previous valid file as `.bak`; if the current file is invalid, read `.bak` and say so. Born from a
   crash that left `logins.json` full-length and zeroed, which was then read as "no accounts" and made
   permanent by the next write. That is *our* failure mode, one layer below our journal. Adopt.
3. **`internal/provider/account.go:1611-1630`** — the exact rotating-refresh problem, in the wild:
   a refresh already sent is awaited under `context.WithoutCancel` + 30 s because "an answer dropped
   leaves magpie holding the spent one, which the next refresh is refused for
   (`refresh_token_reused`)". Independent confirmation of the journal, and of not cancelling a refresh
   on client disconnect. Our 75 s total deadline is the same instinct with a bound.
4. **`netguard.Public(addr)` (`internal/netguard/netguard.go:1-8`)** — one predicate covering
   loopback, RFC1918, CGNAT/Tailscale, link-local (169.254.169.254), documentation, fake-IP, Teredo,
   NAT64, ULA, IPv4-mapped. Our `--portal` override is the one URL we didn't type; adopt a small
   version of this predicate instead of only "https or loopback".
5. **`Not tried:` in the commit body.** Naming what was *not* run is the highest-value habit in their
   history. Adopted into the commit template.
6. **Empty states are instructions** (`pages.go:1062`) and **unknown renders as unknown**
   (`pages.go:1987-1991`) — I had the second as a rule, not as a visible state. Both go into UI.md.

## What I caught that Capy missed

1. **The 63-line sign-in page is the ceiling, not a starting point** (`signinpage.go:46-62`). Capy
   saw its style; missed that the whole page — mark, card, check/cross, light/dark, reduced motion,
   hyphen-safe wrapping — is 63 lines with no framework. That is what makes a UI affordable here.
2. **`prefers-reduced-motion`, `color-scheme`, and `overflow-wrap` are not decoration** in a page a
   user sees once, at 2am, on a projector. Cheap and skipped by everyone.
3. **`i18n.go`'s mechanism** (every string is a key, a test fails on an unknown one). Capy noted the
   GUI rules; missed that the TUI's string table is the *cheap* half and enforceable today.
4. **A tag is not a release** (`code-standards.md:180-205`) — the exact gate to copy (ancestor of
   main, green on the tagged commit, assets present, Latest).
5. **The Nous preset is key-only** (`presets.go:680-689`) and they retired risky integrations into
   plugins over vendor terms (`AGENTS.md:36-50`). The second is direct evidence for our kill
   criterion; the first explains why magpie cannot help us.
6. **The filelock's failure mode is unsafe for us** (below).

## The four rulings

**R1 — `filelock` shape yes, its policy no.** Capy's steal #3 says take `filelock`. Read
`internal/filelock/filelock.go:1-6, 45-88`: wait 10 s, then **proceed without the lock and log**, and
remember a path that timed out to cut its next wait to 200 ms. For a settings file that is a
reasonable availability trade. For the single-use refresh token it is the exact accident the whole
design exists to prevent: two writers, one POST each, `refresh_token_reused`, chain revoked. **Ruling:
same package shape, opposite policy — wait, then fail closed.** `auth.lock` contention means another
owner is refreshing; adopt its result or exit non-zero, never "proceed anyway".

**R2 — quota meters are dishonest in v1; show the limit, not a percentage.** Capy's steal #2
(`pages.go:1982-2040`) is beautiful because magpie *reads the vendor's quota*. We cannot: the JWT
carries the ceiling (`rate_limit_rpm=50`, `tpm=500000`) but not the window's used count, and the
upstream's own accounting is authoritative. Rendering `███░░░░░ 37% used` from our local counters
would be a lie the first time another client shares the credential. **Ruling: show n/N of the limit
from our own counts as plain numbers, label the window "local counts", and pass 429s through as the
truth.** A meter waits for an endpoint that reports usage, which Nous does not expose to us.

**R3 — `LESSONS.md` starts at ~40 lines, not 145 KB.** Capy is right that a mandatory pre-read at
our size is a tax; I am right that the discipline must exist from commit one. **Ruling: append-only,
one entry per escaped defect, format `rule → why → evidence (commit)`, read it when touching
`internal/cred` or `ui/`, not on every change. Promote to code-standards after it bites twice.**

**R4 — port 8686, name Keryx.** Capy's composite used 8787, which is RStudio's default; avoid.
`8686` is verified free and visually distinct from Hermes's 8645. `Keryx` (κῆρυξ, herald) is the
Hermes role without the Hermes name or the Nous trademark. Wren/Siskin stay as friendly alternates.

## What this changes in the final plan

- UI moves from "maybe a TUI" to **three surfaces**: `status`/`--json` (contract), `watch` (one
  screen, row grammar, meter-free), the 63-line sign-in page. Web card optional, same HTML.
- `internal/cred/store.go` gains **`lastgood`**: `.bak` beside the authority, read `.bak` when the
  authority does not parse, refuse to write over an unparseable file without saying so.
- A **`safedial`** predicate for `--portal`, not just a scheme check.
- `filelock` exists, **fails closed**, and its timeout is an error with a runbook line.
- Commit body gains **`Not tried:`**; PR gains **`Broken by hand:`**.
- Background refresh ticker at `exp - 10m` with jitter, so a refresh never lands on a request path.
- `LESSONS.md` is ~40 lines at M0 and grows only from incidents.
