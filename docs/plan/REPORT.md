# REPORT — Keryx: one binary that owns the Nous Portal credential

Date: 2026-12-15. Everything below is decided, measured, or explicitly listed as open. The technical
plan is `PLAN.md`; the UI is `UI.md`; the process is `GIT-PLAN.md`. This document is the one a human
reads first.

## 1. Where this started, and what is already done

The Nous Portal provider in OpenCode ran through Hermes: a Python agent framework of **3.6 GB**,
used here for two things — an OpenAI-compatible proxy on `127.0.0.1:8645` and a monthly
`hermes auth add nous`.

Done, and reversible:

| Work | Result | Evidence |
|---|---|---|
| Prune Hermes in place | **3.6 GB → 239 MB** (93%) | 9-check harness, end-to-end completion `FINAL SLIM OK` |
| Second pass | 319 → 239 MB: `bin/tirith`, six unimported packages, tkinter/tcl, headers, pycache | `-X importtime` on a copied launcher, not static guessing |
| Recovery path | 81 pinned packages, `uv pip install` proven | `~/.local/share/hermes-prune/README.txt` |
| Prove the token is the bearer | direct `curl` to `inference-api.nousresearch.com` returned 200 with no Hermes process | 200 `DIRECT OK` |

The install still works. Nothing in this report is needed to keep it working today.

## 2. The decision, stated honestly

**Rewrite in Go, for credential ownership — not for disk.** 239 MB is 1% of 21 GB free; the disk
argument is dead and should not be repeated.

The real problem is that a **single-use, rotating** refresh token currently has more than one possible
redeemer: the proxy, the watchdog (conditionally), `hermes auth status` (it *can* redeem — a 120 s
window), and a stray `hermes auth add`. Wrong redemption returns `refresh_token_reused` and revokes
the chain. Twice in this session a token was rotated by a request the operator did not make.

So the product is: **credential ownership with at-most-once redemption, with an OpenAI-compatible
proxy attached.** ~1,600 lines of code, ~800 of tests, 7–10 focused days. The proxy is the easy part.

This account is a **free Hermes tier** (`paid_access=false`, `rate_limit_source=free_hermes_agent`,
50 rpm / 2,100 rph / 500k tpm), not a paid subscription. The plan says so everywhere.

## 3. What the five rounds changed

Four rounds established the credential design. The fifth (the magpie audit, two independent passes)
changed the UI, the git process, and four specifics that were wrong:

| # | Objection | Ruling | Change |
|---|---|---|---|
| R1 | "Wait 10 s, then proceed without the lock" is magpie's `filelock` policy | **Fatal** for a rotating token. Magpie's own `claudelock` already fails closed for credentials; adopt that, enforce the distinction with a guard test | `auth.lock` is its own type, exits 5 on contention, never degrades the serve path; boot proves `flock` actually excludes on this filesystem |
| R2 | Local quota meters ("37% of 50 rpm") | The JWT carries the ceiling, not the window's used count; the upstream is authoritative. A share is the same lie with fewer pixels | Counts only, labelled *since this process started*; 429's `Retry-After` is the truth |
| R3 | `LESSONS.md` at 145 KB is a tax | Line count is the wrong budget; checkability is the budget | ~3 lines to start, each `rule — because <incident> — enforced by <test>`, delete anything without the third field |
| R4 | Port choice | 8686 is free and distinct; Hermes keeps 8645 until the swap | Final port **8686**; trial on 8686; OpenCode's `baseURL` changes once, at cutover |

Three plan inconsistencies Capy found were also fixed:

1. The adopt predicate used `exp > now+120s`, which swallows the proactive ticker and makes `force`
   defeat file-based coordination. **Adopt iff the refresh token on disk differs from the one this
   refresh was requested with** — one safe test for ticker and 401.
2. The epoch lived in the journal, so restoring `auth.json.bak` re-armed a stale epoch. **The epoch
   now lives inside `providers.nous`** and is restored with the credential it describes; a test
   restores `.bak` and expects `epoch_regressed`.
3. `status` printed only the expiry, so after `phase=="sent"` it reported healthy while the journal
   said UNKNOWN. **`status` prints the journal phase**; `unknown` outranks `expiring`.

## 4. The audit: what magpie is, and what is worth taking

Magpie is the same problem generalized — "all your plans, one pool, any agent" — 743 MB, 12,507
commits, 6,564 tags, 128 internal packages. Its Nous preset is **key-only** (`presets.go:680-689`):
a pasted Portal API key as Bearer. No device flow, no refresh. It cannot solve this problem, which is
why it is inspiration, not a dependency.

**Take (5):**

1. **The 63-line sign-in page** (`internal/signinpage/signinpage.go`): one HTML document, inline CSS,
   one inline SVG, light/dark, reduced motion, hyphen-safe wrapping. Our browser landing page is this
   afternoon's work, not a frontend.
2. **Row grammar** (`tui/pages.go:1070-1124`): `name · id · ●/○ state · detail · muted note`; the
   hollow circle is always paired with the reason **in words**; a failure is a trailing clause on the
   same line; secrets render masked.
3. **Squash-only commits whose subject is behaviour**, with a body that records what was run, what
   was **not** run (`Not tried:` appears in 247 of the last 400 bodies), and the test that fails
   without the change.
4. **`lastgood`**: keep the previous valid file; a crash that zeroed `logins.json` was read as "no
   accounts" and made permanent by the next write. One layer below our journal, same failure mode.
5. **`netguard.Public(addr)`**: one predicate for loopback/RFC1918/CGNAT/link-local/metadata/NAT64,
   used for the one URL we did not type (`--portal`).

**Do not take (3):** 128 packages for 1,600 lines; a tag and a release per merge (6,564 tags, a
separate releases repo, 31 assets); GUI i18n across five languages and a PR video pipeline.

Also confirmed by magpie's own `AGENTS.md`: it **retired risky subscription integrations into
community plugins because reaching them can break the vendors' terms**. That is independent evidence
for our kill criterion and for keeping this private and personal.

## 5. UI: three surfaces, one vocabulary

One status screen, one sign-in page, one text mode. No dashboard, no settings editor, no request
filter. The UI answers three questions in under five seconds: *is it working, when does it expire,
what do I do when it doesn't.*

| State | Tells the human |
|---|---|
| `OK` | valid, epoch monotonic, journal clean |
| `EXPIRING` | refresh scheduled; nothing to do |
| `UNKNOWN` | serving the token on disk until HH:MM; **do not re-login before then** |
| `QUARANTINED` | terminal code; run `keryx login`; old grant kept for forensics |
| `REGRESSED` | a snapshot restored an older credential; run `keryx login` |
| `CHALLENGE` | 428 on a needed path; this is a kill criterion — stop |

`status`/`--json` is the contract (scripts, watchdog). `watch` is 1 Hz, 80×24, no TUI framework.
`login` serves the 63-line page and also prints the URL/code for a headless host. Every visible
string is a key in `ui/strings.go`; color is never the only signal; no body, prompt, or token ever
reaches a UI string. All three are read-only and mechanically forbidden from refreshing.

## 6. Git and process

Trunk-based, squash only, `main` protected. Two agents, one human:

```
main
agent/me/<issue>-<slug>       human-operated agent
agent/capy/<issue>-<slug>     independent reviewer / disjoint issues
spike/<slug>                  throwaway, never merges
```

- One worktree per agent, never the other's; `git show --stat` before every push.
- Subject names the area and the behaviour; body carries `Why / Verified / Not tried / Test / Issue`.
- Reviewer pulls the head, merges onto current main, **runs it**, and for credential changes **breaks
  it on purpose** to watch the new test go red. Reading a diff is not a review.
- Labels by kind/area/risk/state/owner; every issue belongs to a milestone; the board has no card
  that is not an issue.
- Tags at milestone boundaries, not per merge: `v0.1.0` at M1 … `v1.0.0` after M5 holds. A tag is not
  a release: ancestor of main, CI green on the tagged commit, assets attached, marked Latest.
- `LESSONS.md` from commit one; an escaped defect gets a line or a test, not a paragraph.

## 7. Phases and milestones

Development order is deliberate: **nothing that can spend the token is built before the thing that
makes spending it safe exists.** The stub portal and the drills come first.

| Milestone | Content | Exit criterion | Est. |
|---|---|---|---|
| **M0** | repo, CI, templates, labels, board, ADRs, code standards; `keryx version` compiles | CI green; templates exist; ADR-0001..0003 merged | 0.5 d |
| **M1** | credential core: store, `.bak`, epoch, journal, single flight, exit 5 | four SIGKILL drills + positive control pass against the stub; no POST on boot with `sent` | 2–3 d |
| **M2** | `login`: device flow + `--paste` | stub-only; value assertions (`agent_key == access_token`, `expires_at == jwt.exp`, scope) | 1–2 d |
| **M3** | proxy: gating, streaming, 401 retry, `[DONE]` shim | real completion on 8686; shim frame asserted; 50 concurrent 401s = one POST; `-race` | 2 d |
| **M4** | UI: `status`, `watch`, sign-in page, `/health`, unit hardening | golden 80×24 renders; no string bypasses the table; guards pass | 1–2 d |
| **M5** | cutover | two forced rotations with fingerprint match on 8686, live SSE across a refresh, then OpenCode on 8686 | 1 d + observation |
| **M6** | decommission | 30 days clean; `~/.hermes` removed; `login` proven without it | calendar |

The cutover gate is the only irreversible step. Before the first rotation on the real portal, rollback
is safe. After it, the safety net is `keryx login`, not the old install — which is exactly why M0–M4
are gated on the stub.

## 8. Kill criteria (stop, do not work around)

1. A 428 on a path the proxy needs.
2. A 403 with no `error` and no `x-vercel-mitigated` (the plan coerces it to terminal).
3. The portal requiring a header we cannot supply without a browser.
4. Two forced logins in the first month the taxonomy cannot explain.
5. Any evidence that Nous treats this use as a terms violation. The account is free-tier; the honest
   response is to stop, not to evade.

## 9. Open decisions for the human

1. **Name: Keryx** (κῆρυξ, herald — the Hermes role without the name). Alternates: Wren, Siskin.
   Confirm or override before the repo goes public; renaming is a module path, a binary, a unit, one
   sed.
2. **Port: 8686**, verified free. Confirm.
3. **Private repo now**, or stay local until M1? The plan assumes private
   `github.com/10xdev4u-alt/keryx`.
4. **Hermes for 30 days after cutover, or delete at the swap?** 239 MB vs the ability to read its
   source when the portal changes. Plan says keep it disabled for 30 days, then remove.
5. **The one real device login** at M2/M5 is the human's, not the agent's: a real grant may retire the
   live one.

## 10. What exists after this report

- `PLAN.md` — 400+ lines: decision table, state machine, HTTP contract, security, runbook, drills,
  cutover, kill criteria, phases.
- `UI.md` — the three surfaces, the six states, the enforcement table, the anti-scope.
- `GIT-PLAN.md` — branches, commits, labels, milestones, board, PR flow, CI, releases, seed issues.
- `AUDIT-mine.md`, `AUDIT-capy.md`, `AUDIT-EXCHANGE.md`, `AUDIT-r2-capy.md` — the independent audit,
  the cross-examination, and the four rulings, with file:line evidence.
- This repository, with the documents committed, the templates installed, the labels and milestones
  created, and the first issues on the board.

No production code is written until you accept the plan. That is the order you asked for.
