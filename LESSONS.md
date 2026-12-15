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
  POSTs and a revoked chain — enforced by `TestAuthLockHasNoProceedPath` (guard test: no `held=false`
  branch reachable from `cred.Refresh`).
- **Unknown is not empty** — because a crash left `logins.json` full-length and zeroed, the reader
  reported "no accounts", and the next write made that permanent — enforced by
  `TestUnparseableStoreIsUnknown` and `TestUnparseableStoreIsNeverOverwritten`.
- **A backup restore silently re-arms a spent credential** — because the epoch lived in the journal,
  not in the file the backup restores — enforced by `TestRestoredBakReportsEpochRegressed`.
- **`status` is not read-only if it can redeem** — because `hermes auth status nous` can spend a
  refresh token inside a 120 s window — enforced by `TestStatusImportsNoRefresh` and by the
  `internal/cred` POST guard.
