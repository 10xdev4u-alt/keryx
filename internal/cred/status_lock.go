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
// A writer in this process also holds auth.lock exclusively, so ReadStatus
// reports state_changing against this process's own lock, exactly as it does
// for a peer. ReadStatus keeps that conservative answer for status/watch/UI.
// The one in-process readiness reader, /health, uses ReadHealth (health.go)
// instead: it keeps ReadStatus's stable snapshot when available and falls back
// to the serving path's lock-free readiness check only on state_changing, so a
// ticker refresh holding the lock is not reported as a false 503.
package cred

import "errors"

var (
	errStatusLockBusy    = errors.New("the credential lock is held by a writer")
	errStatusLockChanged = errors.New("the credential lock changed while the snapshot was read")
)
