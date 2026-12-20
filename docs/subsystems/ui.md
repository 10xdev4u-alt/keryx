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

## Status snapshot and rendering

`keryx status [--json]` builds one `cred.StatusSnapshot` (`internal/cred/status.go`) by reading
`~/.hermes/auth.json`, `refresh-inflight.json`, `credential-epoch` and `credential-quarantine.json`
from disk. It never refreshes and writes nothing. To keep the authority and witness from different
writer generations from being read together during a login, it takes a non-blocking shared `flock`
on the existing `auth.lock` when that file exists, opened read-only; it never creates or writes the
lock file. If a writer holds the lock, the lock file appears during the read, the lock inode
changes, or the lock cannot be read or locked, the snapshot is `UNKNOWN` with reason
`state_changing` or `lock_unverifiable`, unknown presences and no login recommendation. If
`auth.lock` is absent, no writer has started; the read re-checks it is still absent afterwards.
The snapshot has no `[]byte` and no arbitrary-string field: enums, booleans, counts, timestamps and
durations only, so no token, body, header or fingerprint can reach a rendered surface.

Precedence follows the refresher, so status cannot call a state healthy that `Refresh` or `Replay`
would refuse: absent or unreadable authority is `UNKNOWN` (`reason` names which); unreadable witness
is `UNKNOWN`; an authority epoch below the witness (or an epochless authority carrying the witnessed
refresh chain) is `REGRESSED`; unreadable quarantine is `UNKNOWN`; a quarantine for the current
refresh chain is `QUARANTINED`; unreadable journal is `UNKNOWN`; a matching journal ahead of the
authority is `REGRESSED`; a matching answered non-200 journal is classified with the refresher's
`terminalOrRetryable`, so a challenge (`428`, or `challenge_required` on a non-5xx answer;
`x-vercel-mitigated` makes only 403/428/429 an edge-retryable answer) is `CHALLENGE` and a terminal
refusal that kept its journal because the quarantine write failed is `QUARANTINED`; a matching
unapplied answered 200 journal is validated with the same pure `parseTokenResponse` parser `Replay`
uses, and a body it would reject (or an exhausted epoch) is `UNKNOWN` with reason
`journal_unreplayable`; a matching `sent` journal at or past the authority's epoch is `UNKNOWN`
(outranking `EXPIRING`); otherwise `exp - now < 10m` is `EXPIRING` and anything else is `OK`. An
edge-mitigated 428 and any other answered non-200 the refresher treats as retryable do not set
state. A journal for another chain, or one a later authority epoch superseded, is still printed as
the journal phase but does not set the state (its body is not validated); the refresher would
discard it rather than refuse. The refresher's `due` uses the same strict `< 10m` comparison as
status. `ErrChallenge` keeps the answered challenge journal as the durable `CHALLENGE` state (#35),
which is the record this snapshot reads.

`terminalOrRetryable` and `parseTokenResponse` are pure, side-effect-free helpers: no I/O, logging,
network or clock. Status calls them from its read-only snapshot and `TestStatusImportsNoRefresh`
cannot see inside `refresh.go`, so keep them free of side effects.

`internal/ui/status.go` renders the grep-friendly text (seven lines, never more than twelve) and the
JSON from that same snapshot; `RenderText` and `RenderJSON` read no clock, no file and no
environment. Every visible string is a key in `internal/ui/strings.go`;
`TestEveryUIVisibleStringIsAKey` scans the UI sources for literals that bypass the table. `keryx
status --json` emits `state`, `reason`, `authority`, `epoch`, `epoch_set`, `witness`, `witness_epoch`,
`has_access_token`, `has_refresh_token`, `scope_present`, `scope_ok`, `access_expires_at`,
`journal_phase` (`none`|`sent`|`answered`|`corrupt`|`unknown`), `journal_status` and `checked_at`.
`reason` is one of the closed `StatusReason` values (`journal_sent`, `journal_corrupt`,
`journal_unreplayable`, `authority_absent`, `authority_unreadable`, `witness_unreadable`,
`quarantine_unreadable`, `state_changing`, `lock_unverifiable`); `authority` and `witness` are
`present`|`absent`|`unreadable`|`unknown`. Golden text and JSON for all six states are
`internal/ui/testdata/status_*.{txt,json}`. Deadlines in the action line include seconds
(`until 12:42:18Z`), and duration magnitudes are computed in unsigned arithmetic so a year-0001
expiry cannot render a negative age.

Exit codes: `0` for `OK` or `EXPIRING`; `2` for every other state (`UNKNOWN` including absent,
`state_changing`, `lock_unverifiable` and `journal_unreplayable`, `QUARANTINED`, `REGRESSED`,
`CHALLENGE`); `4` for misuse or a stdout write error. Status never takes an exclusive lock, so the
lock-contention codes do not apply. ADR 0008 records how this supersedes the status examples and
exit-code mapping in the historical plan (`docs/plan/PLAN.md`, `docs/plan/UI.md`).

## Rules

| Rule | Enforcement |
|---|---|
| No surface may refresh | `TestStatusImportsNoRefresh`: it runs the guard and scans `<internal/ui>`, `internal/cred/status.go`, the `status_lock*.go` files and `cmd/keryx/status.go` for network, refresh and write imports/calls and for `oauth/token` |
| No body, prompt, token, or header in a UI string | the snapshot struct has no `[]byte` or arbitrary-string field; only counts, durations, enums; `TestStatusSnapshotHasNoRawStringsOrBytes` checks the struct and a fixture with tokens |
| Every visible string is a key in `ui/strings.go` | `TestEveryUIVisibleStringIsAKey` parses the UI sources and fails on an unknown literal |
| Color is never the only signal | no ANSI escape in the status text; golden renders run with `NO_COLOR=1` |
| 80×24 | golden render of all six states at 80×24 (`watch`, #16) |
| A count says what it counts | "since this process started", never a percentage of a window we do not own |

## The sign-in page

One HTML document, inline CSS, one inline SVG, no fonts, no scripts beyond a copy button with a
textarea fallback. Light and dark from `prefers-color-scheme`, `prefers-reduced-motion` respected,
long codes allowed to wrap, short hyphenated words kept whole. The terminal prints the same URL and
code so a headless host never needs a browser.

## Deliberately absent

No settings editor, no provider list, no routing, no pools, no charts, no themes, no plugins, no
translations. If a feature needs a second screen, it is not in v1.
