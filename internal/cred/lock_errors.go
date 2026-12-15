package cred

import "errors"

var (
	// ErrLocked means another process holds the credential lock. The caller
	// must not proceed without it: two redeemers are how a chain is revoked.
	ErrLocked = errors.New("credential lock is held by another process")

	// ErrNoLock means the filesystem accepted a lock but does not exclude
	// anyone (an NFS home without lockd is the usual case). This is a startup
	// refusal, not a warning: a lock that excludes nothing is worse than none,
	// because it looks like safety.
	ErrNoLock = errors.New("this filesystem does not provide working flock")

	// ErrUnsupported means the platform has no implementation.
	ErrUnsupported = errors.New("credential locks are not supported on this platform")
)
