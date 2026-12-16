//go:build unix && !aix && !solaris

package cred

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

// flock is a variable for one reason: the failure the boot check exists to catch
// cannot be produced on a healthy filesystem. An NFS home without lockd accepts
// an exclusive flock and excludes nobody; tests swap in a no-op here to prove the
// check would refuse to start on such a machine.
var flock = syscall.Flock

// stillSameFile is a seam for the same reason: the replacement it guards against
// is a race, and a race cannot be scheduled in a test from outside.
var stillSameFile = sameInode

// authLock is a held flock on the authority's lock file. It has no "unlocked"
// state and no exported constructor: the only way to run code under the lock is
// WithAuthLock, and the only way to hold a handle is inside this package.
type authLock struct {
	mu sync.Mutex
	f  *os.File
}

var errLockReleased = errors.New("auth lock is not held")

// acquireLock takes an exclusive flock on lockPath, retrying for at most wait.
//
// flock, not fcntl record locks: Hermes flocks this file (fcntl.flock,
// hermes_cli/auth.py:596) and on Linux the two mechanisms do not exclude each
// other, so any other choice would be exclusive against nobody that matters.
func acquireLock(lockPath string, wait time.Duration) (*authLock, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", lockPath, err)
	}
	deadline := time.Now().Add(wait)
	for {
		err := flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			// A lock is only worth holding if it is on the file callers will
			// find later. If a cleaner or a "repair" replaced the inode between
			// our open and our flock, two processes each hold a lock on a
			// different file and ErrNoLock never fires.
			if !stillSameFile(f, lockPath) {
				f.Close()
				return nil, fmt.Errorf("%w: %s was replaced while being locked", ErrNoLock, lockPath)
			}
			return &authLock{f: f}, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			// EWOULDBLOCK and EAGAIN are the same errno here, so one check
			// covers both spellings.
		case errors.Is(err, syscall.ENOLCK), errors.Is(err, syscall.EOPNOTSUPP):
			// The share refuses locking outright. That is the same starting fact
			// as a fake flock — exclusion is impossible here — so it gets the
			// same sentinel, and a boot check that exits on ErrNoLock exits.
			f.Close()
			return nil, fmt.Errorf("%w: flock is unsupported here: %v", ErrNoLock, err)
		default:
			f.Close()
			return nil, fmt.Errorf("flock %s: %w", lockPath, err)
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, fmt.Errorf("%w: %s", ErrLocked, lockPath)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// release closes the descriptor, which drops the flock: POSIX releases a lock
// when the last descriptor for that open file description closes, so an explicit
// LOCK_UN would be a second way to say the same thing.
func (l *authLock) release() error {
	if l == nil {
		return errLockReleased
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errLockReleased
	}
	f := l.f
	l.f = nil // before Close: a descriptor we no longer own is never retried
	return f.Close()
}

// sameInode reports whether the descriptor and the path still name one file.
func sameInode(f *os.File, path string) bool {
	held, err := f.Stat()
	if err != nil {
		return false
	}
	onDisk, err := os.Stat(path)
	if err != nil {
		return false
	}
	h, ok := held.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	d, ok := onDisk.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return uint64(h.Dev) == uint64(d.Dev) && uint64(h.Ino) == uint64(d.Ino)
}

// ProveExclusion is the boot check: take the lock, then require a second
// exclusive lock from a second descriptor to be refused. The two descriptors are
// in one process: a filesystem that emulated flock per process instead of per
// open file description would pass this, but every real kernel is
// per-description, and the drill against a live Hermes process is what covers
// the cruder failures. A filesystem where
// flock is a no-op lets the second lock in and this returns ErrNoLock; the
// daemon must exit rather than run unprotected.
//
// It takes the authority path, not the lock path, so it cannot be pointed at
// auth.json and truncate the credential it exists to protect. It never writes:
// Hermes stamps its pid into this same file and a boot check has no business
// adding anything to it.
func ProveExclusion(authPath string, wait time.Duration) error {
	lockPath := AuthLockPath(authPath)
	if lockPath == authPath {
		return fmt.Errorf("prove exclusion: %q is already a lock path", authPath)
	}
	l, err := acquireLock(lockPath, wait)
	if err != nil {
		return err
	}
	defer l.release()

	// O_CREATE is deliberately absent: a missing file here means the proof is
	// running against something that is not the lock just taken.
	other, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("%w: second open: %v", ErrNoLock, err)
	}
	defer other.Close()
	if err := flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		_ = flock(int(other.Fd()), syscall.LOCK_UN)
		return fmt.Errorf("%w: a second lock succeeded while the first was held", ErrNoLock)
	} else if !errors.Is(err, syscall.EWOULDBLOCK) {
		// Any other failure — ENOLCK, EOPNOTSUPP, EACCES from a share that
		// forbids locking — also means exclusion is unproven. Reporting it as a
		// plain error would let a boot check keying on ErrNoLock continue.
		return fmt.Errorf("%w: the second lock failed with %v, not contention", ErrNoLock, err)
	}
	return nil
}
