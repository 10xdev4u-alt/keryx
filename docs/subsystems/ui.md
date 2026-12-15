# UI subsystem

Source: `internal/ui/`. Spec: [UI.md](../plan/UI.md). Inspiration, not code:
magpie's `internal/signinpage/signinpage.go` (63 lines) and its row grammar
(`internal/tui/pages.go:1070-1124`).

## Three surfaces

| Surface | Command | Contract |
|---|---|---|
| Text | `keryx status` | stable enough to grep; ≤ 12 lines |
| JSON | `keryx status --json` | the watchdog and tests read this, not the text |
| Watch | `keryx watch` | 80×24, 1 Hz, alternate screen, no TUI framework |
| Card | `keryx ui` | loopback, read-only, same HTML as the sign-in page |

All four are **read-only**: same snapshot as `status`, never refresh, never touch the journal, never
write.

## The six states

`OK`, `EXPIRING`, `UNKNOWN`, `QUARANTINED`, `REGRESSED`, `CHALLENGE`. Each renders a word, a sentence
of what to do, and — where it matters — the **forbidden** action. `UNKNOWN` outranks `EXPIRING`
because the journal, not the clock, decides.

## Rules

| Rule | Enforcement |
|---|---|
| No surface may refresh | `invariants_test.go`: UI packages must not import `cred.Refresh` or contain `oauth/token` |
| No body, prompt, token, or header in a UI string | the snapshot struct has no `[]byte` or arbitrary-string field; only counts, durations, enums |
| Every visible string is a key in `ui/strings.go` | test scans the UI sources for literals and fails on an unknown one |
| Color is never the only signal | golden render with `NO_COLOR=1` |
| 80×24 | golden render of all six states at 80×24 |
| A count says what it counts | "since this process started", never a percentage of a window we do not own |

## The sign-in page

One HTML document, inline CSS, one inline SVG, no fonts, no scripts beyond a copy button with a
textarea fallback. Light and dark from `prefers-color-scheme`, `prefers-reduced-motion` respected,
long codes allowed to wrap, short hyphenated words kept whole. The terminal prints the same URL and
code so a headless host never needs a browser.

## Deliberately absent

No settings editor, no provider list, no routing, no pools, no charts, no themes, no plugins, no
translations. If a feature needs a second screen, it is not in v1.
