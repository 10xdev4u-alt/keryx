# UI subsystem

Source: `internal/ui/`. Spec: [UI.md](../plan/UI.md). Inspiration, not code:
magpie's `internal/signinpage/signinpage.go` (63 lines) and its row grammar
(`internal/tui/pages.go:1070-1124`).

## Three surfaces

| Surface | Command | Contract |
|---|---|---|
| Text | `keryx status` | stable enough to grep; ≤ 12 lines |
| JSON | `keryx status --json` | the watchdog and tests read this, not the text |
| Watch | `keryx watch` | 80×24, 1 Hz, alternate screen, no TUI framework (renderer only; the CLI subcommand is still a usage stub — see Watch rendering) |
| Card | — (not implemented) | loopback, read-only, same HTML as the sign-in page; the CLI has no `ui` subcommand |

All of these are **read-only**: same snapshot as `status`, never refresh, never touch the journal,
never write.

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
refresh chain) is `REGRESSED`; a witness whose chain id cannot vouch for the authority's chain (no
matching chain id and no validated current-build partial-apply journal) is `UNKNOWN` with reason
`chain_unvouched` (run `keryx login`); unreadable quarantine is `UNKNOWN`; a quarantine for the
current refresh chain is `QUARANTINED`; unreadable journal is `UNKNOWN`; a matching journal ahead of
the authority is `REGRESSED`; a matching answered non-200 journal is classified with the refresher's
`terminalOrRetryable`, so a challenge (`428`, or `challenge_required` on a non-5xx answer;
`x-vercel-mitigated` makes only 403/428/429 an edge-retryable answer) is `CHALLENGE`, a terminal
refusal that kept its journal because the quarantine write failed is `QUARANTINED`, and a matching
answered non-200 journal classified `ErrPossiblySpent` (endpoint 5xx or unrecognised non-2xx after
the POST; durable possibly-spent uncertainty, ADR 0010) is `UNKNOWN` with reason
`journal_possibly_spent` and action copy saying the last refresh may have spent the token, not to
retry, that a valid access token still serves, and to run `keryx login` after it expires or when
ready; a matching
unapplied answered 200 journal is validated with the same pure `parseTokenResponse` parser `Replay`
uses, and a body it would reject (or an exhausted epoch) is `UNKNOWN` with reason
`journal_unreplayable`; a matching `sent` journal at or past the authority's epoch is `UNKNOWN`
(outranking `EXPIRING`); otherwise `exp - now < 10m` is `EXPIRING` and anything else is `OK`. An
edge-mitigated 403/428/429 and any other plain retryable answered non-200 (not possibly spent) do not
set state. A journal for another chain, or one a later authority epoch superseded, is still printed
as the journal phase but does not set the state (its body is not validated); the refresher would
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
`reason` is one of the closed `StatusReason` values (`journal_sent`, `journal_possibly_spent`,
`chain_unvouched`, `journal_corrupt`, `journal_unreplayable`, `authority_absent`, `authority_unreadable`,
`witness_unreadable`, `quarantine_unreadable`, `state_changing`, `lock_unverifiable`); `authority` and
`witness` are `present`|`absent`|`unreadable`|`unknown`. Golden text and JSON for all six states are
`internal/ui/testdata/status_*.{txt,json}`. Deadlines in the action line include seconds
(`until 12:42:18Z`), and duration magnitudes are computed in unsigned arithmetic so a year-0001
expiry cannot render a negative age.

Exit codes: `0` for `OK` or `EXPIRING`; `2` for every other state (`UNKNOWN` including absent,
`state_changing`, `lock_unverifiable`, `journal_unreplayable`, `journal_possibly_spent` and
`chain_unvouched`, `QUARANTINED`, `REGRESSED`, `CHALLENGE`); `4` for misuse or a stdout write error. Status never takes
an exclusive lock, so the lock-contention codes do not apply. ADR 0008 records how this supersedes
the status examples and exit-code mapping in the historical plan (`docs/plan/PLAN.md`,
`docs/plan/UI.md`).

`GET /health` is the narrower readiness question built on the same snapshot: `cred.ReadHealth`
keeps the stable `StatusSnapshot` when one can be read and, only on `state_changing` (auth.lock
held by this daemon's ticker or a peer), falls back to the serving path's read-only readiness check
(parsable authority, quarantine check, unexpired access token). The proxy's `/health` therefore
answers `200` with `state: "UNKNOWN", reason: "state_changing", journal_phase: "unknown"` while an
unexpired token can still serve, instead of a false `503` during the ticker's own refresh; `status`
stays conservative and can still print `UNKNOWN state_changing` for that moment. `/health` also
answers `200` for `journal_sent`/`journal_possibly_spent` only while the snapshot's access token is
unexpired, and `503` for every human-required state including `chain_unvouched`; a validated
partial-apply repair journal still keeps status and `/health` healthy because Refresh/Replay will
repair it. The schema and mapping are in
[`docs/runbook/unit.md`](../runbook/unit.md#health-contract) and
[ADR 0011](../adr/0011-health-and-unit-watchdog.md). The healthcheck script treats status exit `2`
as human-required and does not restart the daemon.

## Watch rendering

`internal/ui/watch.go` renders one 80×24 frame from the same `cred.StatusSnapshot` through pure
`RenderWatch(snapshot, WatchOptions)`: no clock, file, network or environment. The zero-value
options are the `NO_COLOR` render (no ANSI escapes, `*` as the state dot); `WatchOptions{Color:true}`
adds one accent color to the dot and state word (green `OK`, yellow `EXPIRING`, cyan `UNKNOWN`, red
`QUARANTINED`/`REGRESSED`/`CHALLENGE`) and bolds an `UNKNOWN` action including its safe deadline.
Color is never the only signal: the state word and action sentence are always printed, and
stripping ANSI from the color frame yields the plain frame with `●` replaced by `*`. The frame has
a boxed title, state row, access, credential, journal phase, witness, word-wrapped action and
read-only footer; every line is exactly 80 runes and there are exactly 24 lines. Every format and box
character is in `strings.go`, so `watch.go` has no string literal and the table scanner stays strict.
Goldens for all six states are `internal/ui/testdata/watch_<state>.txt`, pinned by
`TestWatchGoldens`, `TestWatchColorMatchesPlainAndKeepsStateWord`, `TestWatchColorUnknownBoldsAction`
and `TestWatchLongContentStaysInsideBox`. This is the renderer only; the `keryx watch` 1 Hz /
alternate-screen loop is a follow-up (the command remains a usage stub).

## Rules

| Rule | Enforcement |
|---|---|
| No surface may refresh | `TestStatusImportsNoRefresh`: it runs the guard and scans `<internal/ui>`, `internal/cred/status.go`, `internal/cred/health.go`, the `status_lock*.go` files and `cmd/keryx/status.go` for network, refresh and write imports/calls and for `oauth/token` |
| No body, prompt, token, or header in a UI string | the snapshot struct has no `[]byte` or arbitrary-string field; only counts, durations, enums; `TestStatusSnapshotHasNoRawStringsOrBytes` checks the struct and a fixture with tokens |
| Every visible string is a key in `ui/strings.go` | `TestEveryUIVisibleStringIsAKey` parses the UI sources and fails on an unknown literal |
| Color is never the only signal | no ANSI escape in the status text; golden renders run with `NO_COLOR=1`; watch color frame strips to the NO_COLOR frame with only `●`→`*` |
| 80×24 | golden render of all six states at 80×24 (`watch`, #16): `TestWatchGoldens` |
| A count says what it counts | "since this process started", never a percentage of a window we do not own |
| Sign-in page dynamic values are escaped text, never markup | `TestSignInEscapesHostileInputs`; `PortalURL` is an http(s) link only without whitespace, control characters or userinfo (`TestSignInPortalURLSchemePolicy`) |
| No token, refresh token, device code, header or body on the sign-in page | `SignInView` has no such field and the fixture with those secrets never renders them (`TestSignInViewCarriesNoSecretAndSecretFixtureNeverRenders`) |
| One sign-in script (the copy handler), no external resources or fonts | `TestSignInPageGoldens`, `TestSignInPageScriptsAndResources` |
| Sign-in document stays under 63 lines | `TestSignInPageGoldens` asserts the rendered line count |

## The sign-in page

`internal/ui/signinpage.go` renders the browser half of the device flow: one complete HTML document
for each state (`SignInWaiting`, `SignInSuccess`, `SignInFailure`). The entry point is
`RenderSignIn(SignInView) string`; it is pure (no clock, file, network or environment) and every
visible word and piece of scaffolding is a key in `strings.go`, so `signinpage.go` carries no string
literal of its own and `TestEveryUIVisibleStringIsAKey` stays strict. The input is the safe subset of
a device-flow answer: portal URL and host, the human-facing user code, already-formatted expiry/timer
text (for example `4:12`; there is no live JS timer), and failure code/message. An empty failure
message renders the default action sentence from the table.

Waiting shows the inline keryx mark, "Approve in browser", the portal host as a link, the selectable
28px mono code in `#code`, a Copy code button (`#copy`) backed by an offscreen read-only textarea
(`#fallback`), `Waiting for approval · <expiry>`, and the "This grants inference only. You can close
this tab." note. Success replaces the body with an inline check and the sentence "Approved. keryx has
the credential; this tab can close."; failure uses an inline cross, the portal error code in mono,
and one action sentence. Exactly one inline SVG and one inline stylesheet appear per document;
waiting has exactly one inline `<script>` (the copy handler: `navigator.clipboard.writeText`, then
textarea selection plus `execCommand("copy")` fallback), success and failure have none. There are no
external fonts, images, resource links or other scripts, and no inline event-handler attributes.
CSS provides light/dark from `prefers-color-scheme`, disables the card animation under
`prefers-reduced-motion`, allows long codes to wrap (`overflow-wrap:anywhere;word-break:break-word`)
and keeps short hyphenated words whole in `<span class="nb">`. The rendered documents are 38–54
lines, under the 63-line ceiling borrowed from magpie's `signinpage.go` (issue #17).

Safety: every dynamic value is collapsed to one line and HTML-escaped for its text or attribute
context. `PortalURL` becomes an `href` only for an `http`/`https` URL with no whitespace or control
characters, a non-empty authority and no userinfo; otherwise the host is rendered as text, and a
host derived from the URL strips any userinfo. `SignInView` has no token, refresh-token, device-code,
authorization-header or body field, so the page cannot render what it cannot carry. Goldens are
`internal/ui/testdata/signin_{waiting,success,failure}.html`. `TestSignInPageGoldens` pins the
goldens, determinism, the line ceiling, one SVG, one script on waiting only, no `http` beyond the
portal link, no external resource markers, and the required media queries;
`TestSignInWaitingPageCopy`, `TestSignInWaitingOptionalFields`, `TestSignInPortalURLSchemePolicy`,
`TestSignInSuccessAndFailurePageCopy` and `TestSignInEscapesHostileInputs` pin copy, optional fields,
URL policy and escaping; `TestSignInLongCodesWrapAndShortHyphensStayWhole` pins wrapping;
`TestSignInViewCarriesNoSecretAndSecretFixtureNeverRenders` checks the view's fields and a fixture
carrying device/access/refresh secrets; `TestSignInPageScriptsAndResources` pins the single copy
handler and absence of inline event handlers or external resources. The terminal prints the same URL
and code so a headless host never needs a browser. This change provides the renderer; wiring it into
`keryx login`'s browser half (and passing it the safe subset) is the login command's follow-up.

## Deliberately absent

No settings editor, no provider list, no routing, no pools, no charts, no themes, no plugins, no
translations. If a feature needs a second screen, it is not in v1.
