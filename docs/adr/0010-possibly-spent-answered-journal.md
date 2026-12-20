# 0010 — A possibly-spent refresh answer is durable uncertainty

Status: accepted (2026-12-21). Supersedes nothing; refines ADR 0003. Related: #36.

## Context

A refresh POST can spend the single-use refresh token and then receive an endpoint 5xx or an
unrecognised non-2xx answer. A proxy or HTML error after the portal rotated is the concrete case,
represented by the stub's `500after` mode. The status alone cannot distinguish a refusal before the
spend from an answer generated after it, and a probe is itself a redemption: re-POSTing a spent
refresh token answers `refresh_token_reused` and revokes the chain.

Before this decision `redeem` unlinked the answered journal for every non-200 except a challenge and
returned `ErrRetryable` (wrapping `ErrPossiblySpent` for 5xx/unrecognised answers). The serve ticker
skipped that fingerprint in memory, but the demand-driven 401 path and every restart re-POSTed the
spent token; the `500after` drill existed to show that retry revoking the chain.

Issue #36 recorded three options:

1. Keep the non-200 journal and treat it as durable uncertainty — never auto-repost the same grant.
2. Keep the journal only for statuses a proxy generates after the spend (5xx) and still unlink for
   4xx, betting on portal ordering the drill cannot verify.
3. Accept the current behaviour and document it as a cutover risk.

## Decision

Choose option 1: durable safety over availability.

- A non-2xx answer classified `ErrRetryable` wrapping `ErrPossiblySpent` (endpoint 5xx and
  unrecognised non-2xx) keeps its answered journal in `redeem`. `resolveJournalLocked` keeps it too
  and returns the classification on `Refresh` and `Replay` with no POST, no removal and no
  quarantine. It is not terminal and does not become a quarantine record.
- `Refresh` and `Replay` refuse the same grant while the journal remains. Stale or superseded
  journals keep the existing discard rules: a different refresh-token fingerprint (a new login or a
  peer rotation) or an authority epoch later than the journal's removes the file, so a new grant
  clears naturally. `keryx login` still never touches the journal.
- The serve ticker's existing `RejectedFingerprint` skip is backed by the journal on disk and is
  therefore durable across restarts. The demand-driven 401 path now refuses through the same
  journal with zero POSTs; there is no automatic same-grant retry. A changed refresh token clears
  the skip and makes the journal stale.
- Serve boot treats `ErrPossiblySpent` as nonfatal like `ErrUnknownOutcome`: it logs that the
  on-disk token is served and nothing re-posts, returns 0, and serves the unexpired access token.
  Once the access token is expired, `diskCredential.AccessToken`'s `journalForbidsRefresh` refuses a
  matching answered possibly-spent journal (same fingerprint, not stale or superseded) with an
  `ErrUnknownOutcome` refusal that carries no body, so expired-token requests get 503 instead of
  inviting a 401 refresh. An upstream 401 while the token is unexpired reaches `Refresh`, which
  refuses through the journal without a POST.
- Status reports a matching answered possibly-spent journal as `UNKNOWN` with the new closed reason
  `journal_possibly_spent` and exit 2, with action copy that the last refresh may have spent the
  token, not to retry, that a valid access token still serves, and to run `keryx login` after it
  expires or when ready. The six-state vocabulary and its goldens are unchanged.
- Edge-mitigated 403/428/429 stays plain `ErrRetryable` and unlinks; 428/`challenge_required` stays
  `ErrChallenge` and keeps its journal; terminal refusals still quarantine and unlink. The drill
  stub's `500after` mode stays, and drill rows R (`500`) and R2 (`500after`) plus Go tests assert
  the durable refusal and the new-login clear.

## Consequences

- A possibly-spent answer that arrived before the spend cannot be distinguished from one after it, so
  it now costs availability: proactive and demand-driven refresh park for that grant until the
  access token expires and a human runs `keryx login`, or a peer rotation changes the refresh
  token. This applies to the whole `ErrPossiblySpent` bucket — endpoint 5xx and unrecognised non-2xx
  answers (for example a 400 `invalid_request`, a 404 after a portal path change, or a 429 without
  the edge header). The unexpired access token keeps serving in the meantime; after expiry requests
  get 503 with the runbook pointer.
- Mixed-version hazard: a pre-#71 binary sharing this state directory unlinks the answered
  possibly-spent journal and can re-POST the spent token on the next attempt, revoking the chain.
  Do not run old and new binaries against one state dir; upgrade the binary before it handles a
  possibly-spent answer.
- A spent token is never auto-reposted for the same grant, so the `500after` retry can no longer
  revoke the chain. The old grant stays in `auth.json.bak` and the answered journal stays as
  evidence; a new login mints a new chain and makes the old journal stale.
- Drill exits remain 5 for a possibly-spent refusal because `ErrPossiblySpent` wraps `ErrRetryable`
  (`drill refresh` and `drill boot`); serve boot does not fail-loop because its switch handles
  `ErrPossiblySpent` before `ErrRetryable`.
- Option 2 was rejected because it still bets on portal ordering for unrecognised 4xx answers and
  the classifier already treats an unrecognised non-2xx as possibly spent; option 3 was rejected
  because a revoked chain is the worst outcome in the design.
