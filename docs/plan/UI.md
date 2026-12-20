# UI — Keryx

Scope: **one status screen, one sign-in page, one text mode.** No dashboard, no settings app, no
request table with filters. The daemon's job is to be invisible; the UI's job is to answer three
questions in under five seconds:

1. Is it working?
2. When does the credential expire?
3. What do I do when it doesn't?

Inspiration is magpie's `internal/signinpage/signinpage.go` (63 lines, no framework) and its GUI
taste rules (`docs/code-standards.md:261-270`). The code is ours; only the restraint is borrowed.

## Surfaces

| Surface | Command | Who it's for |
|---|---|---|
| Text | `keryx status` (default) | scripts, 2am, `systemctl status` |
| JSON | `keryx status --json` | the watchdog, tests, future you |
| Watch | `keryx watch` | a human on a laptop, one terminal |
| Sign-in page | served by `keryx login` | the browser half of the device flow |
| Web card | `keryx ui` (loopback, read-only) | "I want it in a browser tab", same HTML as sign-in |

`watch` and `ui` are **read-only**: they read the same snapshot as `status`, never refresh, never
touch the journal, never write.

## The state vocabulary (one word, one sentence)

| Word | Means | The sentence under it |
|---|---|---|
| `OK` | token valid, epoch monotonic, journal clean | nothing; a countdown is enough |
| `EXPIRING` | `exp - now < 10m` | "refresh scheduled; nothing to do" |
| `UNKNOWN` | journal `sent`, no answer | "serving the token on disk until HH:MM. Do not re-login before then." |
| `QUARANTINED` | portal returned a terminal code | "run `keryx login`; the old grant is kept for forensics" |
| `REGRESSED` | store older than the journal's epoch | "a backup or snapshot restored an older credential; run `keryx login`" |
| `CHALLENGE` | 428 on a path we need | "the portal wants a browser challenge; this is a kill criterion — stop" |

Color is never the only signal: a filled dot plus the word. `NO_COLOR=1` and `--plain` drop color
entirely and keep the dot as `*`.

## `keryx status` (text, stable enough to grep)

```
keryx 0.4.0 · nous portal · free tier
state       OK
access      valid 42m 18s (until 21:31:04Z)
credential  providers.nous · epoch 7 · scope inference:invoke
journal     none
witness     epoch 7
action      none
```

Twelve lines maximum (the shipped status is seven). `access` is the line people actually read;
`endpoint`, `upstream` and `today` counters join the snapshot when serve exposes them, and `watch`
(#16) owns the 80×24 screen that renders them. The snapshot itself carries no raw strings or tokens —
only enums, flags, counts, timestamps and durations.

## `keryx watch` (one screen, 1 Hz, zero dependencies)

80x24 minimum, alternate screen, redraw in place with ANSI. No bubbletea: one screen does not need
a runtime. Every rune goes through `ui/strings.go` so a test can prove no string bypasses it.

```
┌  keryx ──────────────────────────────────── nous portal · free tier ┐
│                                                                    │
│   ●  OK                      access valid for 42m 18s              │
│                                                                    │
│      credential   providers.nous · epoch 7 · inference:invoke      │
│      refreshed    22m ago · next check 21:09Z · journal clean      │
│      endpoint     http://127.0.0.1:8686/v1          [c] copy       │
│      upstream     50 rpm · 500k tpm · free_hermes_agent            │
│      today        1204 requests · 3 errors · p50 840ms             │
│                                                                    │
│   last requests                                                    │
│      20:41:07  POST /v1/chat/completions   200   1.2s   3.4KB     │
│      20:40:55  POST /v1/chat/completions   429   0.0s   0.1KB     │
│      20:39:12  GET  /v1/models             200   0.3s   118KB     │
│                                                                    │
│   [l] login   [r] restart service   [c] copy endpoint   [q] quit   │
└────────────────────────────────────────────────────────────────────┘
```

Rows, not cards; a dot, not a stripe; one accent colour; no spinner noise. The last-requests list is
18 rows max and shows **method, path, status, duration, bytes** — never bodies, never prompts, never
the bearer.

An `UNKNOWN` screen replaces the countdown line with the sentence from the vocabulary table and
marks the safe deadline in bold: the thing a human must *not* do is the most prominent line.

## `keryx login` — the sign-in page

The browser half of the device flow. One HTML document, inline CSS, one inline SVG, no fonts, no
scripts except a copy button with a textarea fallback. Light and dark from
`prefers-color-scheme`, `prefers-reduced-motion` respected, long codes allowed to wrap, short
hyphenated words kept whole.

```
┌──────────────────────────────────────┐
│              ( keryx mark )          │
│                                      │
│           Approve in browser         │
│                                      │
│           portal.nousresearch.com    │
│                                      │
│             ABCD-EFGH                │   28px mono, selectable,
│           [ copy code ]              │   copy button, no JS required
│                                      │
│      Waiting for approval · 4:12     │
│                                      │
│  This grants inference only.         │
│  You can close this tab.             │
└──────────────────────────────────────┘
```

Success replaces the card with a check and one sentence: *"Approved. keryx has the credential;
this tab can close."* Failure replaces it with a cross: the portal's code in mono, plus one sentence
of what to do — never a stack trace, never the token.

The terminal side prints the same URL and code, so a headless machine never needs a browser on the
same host: paste the URL anywhere, approve, and the poll finishes.

## Error copy (the part people remember at 2am)

| Situation | What the UI says |
|---|---|
| portal 500 during refresh | "Nous Portal is temporarily unavailable. Keeping the credential; retrying in 30s." |
| refresh timed out | "No answer from the portal. Unknown — not revoked. Serving until 21:04. Do not re-login before then." |
| terminal grant code | "The portal rejected the grant (`refresh_token_reused`). Run `keryx login`." |
| 428 | "The portal wants a browser challenge. Stop; this build cannot answer it." |
| no credential at all | "No credential. Run `keryx login`." |

Every message names the action and, where it matters, the **forbidden** action. No message says
"something went wrong".

## Rules, and how each one is enforced

| Rule | Enforcement |
|---|---|
| `status`, `/health`, `watch`, `ui` never refresh | `invariants_test.go`: those packages must not reference `cred.Refresh` or `/api/oauth/token` |
| No body, prompt, or token in any UI string | test scans the UI event struct for `[]byte` fields; only counts and durations allowed |
| Every visible string is a key in `ui/strings.go` | test parses the UI sources for string literals and fails on an unknown one |
| Color is never the only signal | snapshot tests render with `NO_COLOR=1` and compare |
| 80 columns, 24 rows | golden test renders the three states at 80x24 and diffs |
| No regressions in the "do nothing" state | golden test for `UNKNOWN` asserts the deadline line is present |

## Anti-scope (deliberately absent)

No settings editor (flags and the unit file are the settings). No routing, no providers, no pools,
no usage history beyond today, no charts, no themes, no plugins, no i18n beyond an English table
(the table exists so translations are possible, not required). If a feature needs a second screen,
it is not in v1.
