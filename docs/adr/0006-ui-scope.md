# 0006 — Three UI surfaces, six states, no dashboard

Status: accepted (2026-12-15).

## Context

The daemon has exactly one credential. The operator needs three answers in under five seconds: is it
working, when does it expire, what do I do when it doesn't. Magpie needs four screens because it has
dozens of providers and accounts; copying that shape would be cargo cult.

## Decision

`status` (text and `--json`), `watch` (one 80×24 screen), the sign-in page, and an optional read-only
web card using the same HTML. Six states: `OK`, `EXPIRING`, `UNKNOWN`, `QUARANTINED`, `REGRESSED`,
`CHALLENGE`.

All are read-only. Color is never the only signal. Every string is a key in `ui/strings.go`. No
settings editor: flags and the unit file are the settings.

## Consequences

- The UI is small enough to test with golden renders and to review in one sitting.
- A future feature that needs a second screen is a new ADR, not a PR.
- The sign-in page stays under 100 lines, which is what makes it affordable at 2am.
