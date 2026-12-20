// Shared read lock for the read-only status snapshot.
//
// Status must observe the authority and the witness from one stable generation:
// a login writes the authority, then the witness, then removes the quarantine,
// all under the authority's lock. Reading while that critical section is half
// done could show a new authority against the old witness and call it REGRESSED,
// advising a second login that would replace the grant just installed.
//
// The guard never creates the lock file and writes nothing. A writer creates the
// lock file before touching any state, so an absent lock file means no writer has
// started; the caller re-checks that it is still absent after reading to catch a
// writer that started mid-read.
//
// In-process callers that already hold auth.lock (for example a future /health
// path invoked while this daemon's own ticker holds the exclusive lock during a
// POST) must not call ReadStatus: the shared flock would report state_changing
// against this process's own lock. Such a path has to distinguish its own lock
// from a peer's before adopting ReadStatus.
package cred

import "errors"

var (
	errStatusLockBusy    = errors.New("the credential lock is held by a writer")
	errStatusLockChanged = errors.New("the credential lock changed while the snapshot was read")
)
