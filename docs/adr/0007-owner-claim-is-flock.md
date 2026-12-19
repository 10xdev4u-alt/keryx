# 0007 — The owner claim is a flock, not an O_EXCL file

Status: accepted (2026-12-18). Amends PLAN.md §4.2 item 1.

## Context

The plan says `owner.lock` is `O_EXCL`, process lifetime, non-blocking, and exit 3 if held. `O_EXCL`
is a create that fails while the file exists. Nothing removes that file when the process is killed,
so after a SIGKILL the next start finds it and exits 3. The unit is `Restart=on-failure`: it restarts
into the same refusal, forever, with the port closed. That is precisely the failure the restart
policy exists to repair, and the same class as the exit-2 trap the plan already warns about.

A pid inside the file does not fix it. Checking `kill(pid, 0)` before unlinking is a time-of-check /
time-of-use race: two starters can both read a dead pid, and the loser can unlink the winner's fresh
claim. The kernel already solves this: a `flock` is released when the last descriptor for its open
file description closes, including when the process is killed.

## Decision

`<state-dir>/owner.lock` is opened `O_RDWR|O_CREATE` and claimed with
`flock(LOCK_EX|LOCK_NB)`. `EWOULDBLOCK` is exit 3. The holder writes its pid for the refusal message;
the pid is not the claim and is never used to decide whether a claim exists. Release is `close` — the
path is never unlinked, because unlinking a lock file lets two processes lock different inodes and
both believe they are alone.

This is the same mechanism as `auth.lock`, and for the same reason: the plan's own §4.2 argues at
length that `flock` on the file Hermes locks is the only call that excludes anything. Reusing it here
keeps one locking story in the codebase.

## Consequences

- A killed daemon releases the claim immediately; restart works without a cleanup step or a human.
- A stale `owner.lock` left by a crash is harmless. Its pid is rewritten by the next owner.
- The file persists between runs. It is one small file in a directory that already holds the journal
  and the witness; treating its absence as "no owner" would be a second, weaker signal.
- The daemon is Unix-only. Windows, aix and solaris compile to `ErrUnsupported`, and `serve` exits 4
  with a clear message instead of serving with no claim.
- On a network filesystem whose `flock` excludes nobody, the claim is as weak as `auth.lock`. Serve
  refuses that filesystem at boot with `cred.ProveExclusion`; the owner claim is covered by the same
  proof whenever the state directory shares the filesystem, which is the documented layout.

## Kill criterion

Reopen this if the claim must be observable by a non-Unix tool, if the state directory and the
authority live on filesystems with different locking semantics, or if a target platform cannot
provide `flock` but must run the daemon.
