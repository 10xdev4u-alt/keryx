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

	// ErrLockReplaced means the lock file changed between open and flock, so the
	// lock this process holds is on an inode nobody else will find. That is a
	// race, not a property of the filesystem: running again is the fix, which is
	// what makes it exit 5 rather than ErrNoLock's exit 4.
	ErrLockReplaced = errors.New("the credential lock file was replaced while being locked")

	// ErrUnsupported means the platform has no implementation.
	ErrUnsupported = errors.New("credential locks are not supported on this platform")
)
