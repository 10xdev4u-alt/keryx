# Lessons

Append-only. One line per escaped defect, in three fields:

```
rule — because <incident or commit> — enforced by <test, grep, or guard>
```

An entry missing the third field is prose; delete it that day. Read this before touching
`internal/cred` or `internal/ui`. When a line bites twice, promote it to a test if it has none, or
delete it if it has one.

- **A lock that proceeds without exclusion is not a lock** — because magpie's `filelock` waits 10 s,
  returns `held=false` and lets the caller write, which for a single-use refresh token means two
  POSTs and a revoked chain — enforced by the unexported handle plus `WithAuthLock`, so no caller
  outside `internal/cred` can hold or drop a lock, and by `TestWithAuthLockDoesNotRunWhenLocked`.
- **A lock is only exclusion if it is the file the other writer locks** — because the implementation
  locked `auth.json.lock` while Hermes computes `auth_path.with_suffix(".lock")`, i.e. `auth.lock`,
  so the two processes locked different inodes and the boot proof passed anyway — enforced by
  `AuthLockPath` deriving the name from the authority and `TestAuthLockPathMatchesHermes` pinning it.
- **Unknown is not empty** — because a crash left `logins.json` full-length and zeroed, the reader
  reported "no accounts", and the next write made that permanent — enforced by
  `TestUnparseableStoreIsUnknown` and `TestUnparseableStoreIsNeverOverwritten`.
- **A backup restore silently re-arms a spent credential** — because the epoch lived in the journal,
  not in the file the backup restores — enforced by `TestRestoredBakReportsEpochRegressed`.
- **`status` is not read-only if it can redeem** — because `hermes auth status nous` can spend a
  refresh token inside a 120 s window — enforced by `TestStatusImportsNoRefresh` and by the
  `internal/cred` POST guard.
- **A record only a crash could clear is a latch** — because the refresh journal was kept until a
  successful replay, so one 500 or timeout made every later refresh `ErrJournalPending` and made
  `ErrRetryable` mean "never retry" — enforced by scoping the journal to its credential fingerprint
  and by `TestStaleSentJournalDoesNotLatch` and `TestAnsweredRejectionIsClearedNotLatched`.
- **The backup's safety check needs a witness the backup cannot restore** — because "epoch must not go
  backwards" was documented but only compared against the live file, which a restore replaces —
  enforced by `credential-epoch` outside `~/.hermes` and `TestRestoredAuthorityIsRefused`.
- **A monotonic epoch must be issued by the same writer that rotates the token** — because the plan
  described the epoch only in prose, so nothing refused a replay of an older credential — enforced by
  stamping `Epoch+1` on the applied credential and `TestAnsweredAppliedOnce`.
- **"Not sent" is a dial error, never a connection error** — because treating any `*net.OpError` as
  "never left" made a reset after the portal consumed the POST look retryable, and the retry redeemed
  one rotation twice — enforced by `definitelyNotSent` checking `Op == "dial"` and
  `TestResetAfterThePostIsUnknown`.
- **A witness that can move backwards is not a witness** — because a late journal replay overwrote
  `credential-epoch` with a lower value, reopening the restore it exists to catch — enforced by
  `recordHighWater` keeping the maximum and by `TestHighWaterNeverMovesBackwards`.
- **A witness must name the chain it witnesses** — because clearing the high-water file on a re-login
  (no epoch) also destroyed the restore protection for the new chain, so a later backup was refreshed
  — enforced by keying the witness to the refresh-token fingerprint and by
  `TestFirstGenerationBakKeepsTheWitness`.
- **A review that is not written down did not happen** — because the PR body was rewritten on every
  force-push, so "five rounds, all closed" was the only trace of the rounds that found the surviving
  bug — enforced by `docs/audit/reviews/pr-<n>.md` plus `scripts/pr-review-log.sh`, which refuses a
  file without its marker (a comment it cannot find again is a comment it posts twice).
- **A seam that can return early is not a seam** — because a drill hook that skipped the write it
  announces would make the row that asserts it a lie — enforced by `drillBlock` blocking until the
  kill and by `TestPausePointsStopWhereTheRunbookSays`, which reads the disk at each of the four
  points.
- **A background job's pid is not always the process you kill** — because a shell function wraps the
  binary, so `kill -9 $!` left keryx alive holding `auth.lock` and every later step of the drill
  exited 5, which reads as a bug in the code — enforced by `scripts/drill-e2e.sh` starting the binary
  directly and by the runbook's note on `exec`.
- **Require the acknowledgement only of the command that can spend** — because `drill boot` never
  POSTs, so a `--drill` and `--portal-url` that it did not use made the documented command fail and
  invited someone to relax the flags on `refresh` — enforced by `validateStore` and
  `TestDrillRefusals` ("boot does not take a portal").
- **A kill mid-write leaves a second complete authority in a temp** — because a SIGKILL between fsync
  and rename skipped the deferred cleanup, leaving `.keryx-*` in `~/.hermes` holding the new token
  forever — enforced by the named writer identity plus sweep in `temp.go`, by
  `TestSweepKeepsALiveWritersTempAndRemovesADeadWritersTemp`, and by drill row 4's no-temp assertion.
- **A retry must prove the token came from the failed chain** — because a 401 admitted under one login adopted a token `keryx login` stored for another, replaying the old request body as the new account — enforced by the `credential_chain` marker, `checkFailedChain`, and `Test401AfterLoginReplacesGrantDoesNotRetryOrPost` / `TestServe401DoesNotRetryAfterALoginReplacesTheGrant`.
- **A possibly-spent refresh answer is durable uncertainty, never an automatic retry** — because a 5xx or unrecognised non-2xx after the POST may arrive after the portal spent the single-use token, and re-POSTing it revokes the chain — enforced by keeping the answered journal in `redeem`/`resolveJournalLocked`, the serve expired-token check, status `journal_possibly_spent`, `TestPossiblySpentJournalBlocksRefreshAndReplayUntilGrantChanges`, and drill rows R/R2.
- **A rotating answer's journal is matched by epoch before fingerprint** — because the journal records the pre-refresh fingerprint, so retiring an already-applied rotating 200 journal (or a superseded non-200 rejection) as "stale" skipped the witness repair and a restored `.bak` was POSTed — enforced by `authoritySupersedesJournal`/`repairWitnessForSupersededJournal` and `TestReplayRepairsWitnessForRotatingAlreadyAppliedAnswer`, `TestTickerRefreshRepairsWitnessForRotatingAlreadyAppliedAnswer`, `TestSupersededSentJournalRepairsWitness`, and `TestSupersededAnsweredRejectionRepairsWitness`.
