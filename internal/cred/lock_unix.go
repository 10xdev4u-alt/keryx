//go:build unix

package cred

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// Lock is a held flock on the authority. It has no "held" boolean and no
// proceed-without-lock state: either the lock is held or AcquireAuthLock
// returns an error. Magpie's filelock deliberately does the opposite for
// settings; for a single-use refresh token that policy is the accident this
// package exists to prevent.
type Lock struct {
	f    *os.File
	path string
}

// AcquireAuthLock takes an exclusive flock on path (normally
// ~/.hermes/auth.json.lock), retrying for at most wait and then failing closed.
// The same file is locked by Hermes, so flock is the only interoperable choice:
// fcntl(F_SETLK) and flock do not exclude each other on Linux.
func AcquireAuthLock(path string, wait time.Duration) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &Lock{f: f, path: path}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			f.Close()
			return nil, fmt.Errorf("flock %s: %w", path, err)
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("%w: %s", ErrLocked, path)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Release unlocks and closes. It is safe to call twice.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

// ProveExclusion is the boot check. It takes the lock, writes a nonce into the
// file, re-reads it, then tries to take a second exclusive lock from another
// open file description. Every step must succeed and the second lock must be
// refused. On a filesystem where flock is a no-op, the second lock succeeds and
// this returns ErrNoLock; the daemon must exit rather than run unprotected.
func ProveExclusion(path string, wait time.Duration) error {
	l, err := AcquireAuthLock(path, wait)
	if err != nil {
		return err
	}
	defer l.Release()

	nonce := fmt.Sprintf("%d-%d\n", os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(path, []byte(nonce), 0o600); err != nil {
		return fmt.Errorf("write nonce: %w", err)
	}
	back, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read nonce: %w", err)
	}
	if string(back) != nonce {
		return fmt.Errorf("%w: the lock file did not keep the nonce", ErrNoLock)
	}

	other, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("second open: %w", err)
	}
	defer other.Close()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		// This should be impossible while l is held. Unlock before reporting.
		_ = syscall.Flock(int(other.Fd()), syscall.LOCK_UN)
		return fmt.Errorf("%w: a second lock succeeded while the first was held", ErrNoLock)
	} else if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
		return fmt.Errorf("second flock: %w", err)
	}
	return nil
}
