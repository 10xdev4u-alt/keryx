//go:build unix && !aix && !solaris

package cred

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// statusReadLock is a shared flock on the existing authority lock file, or the
// record that no lock file existed when the read began.
type statusReadLock struct {
	f      *os.File
	absent bool
}

// acquireStatusReadLock takes a non-blocking shared flock without creating the
// lock file. A held exclusive lock (a login, refresh or peer writer) returns
// errStatusLockBusy immediately rather than blocking a 2am status read behind a
// 75-second POST. An absent lock file means no writer has started; stillValid
// checks after the read that it is still absent.
func acquireStatusReadLock(lockPath string) (*statusReadLock, error) {
	f, err := os.Open(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return &statusReadLock{absent: true}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open status lock %s: %w", lockPath, err)
	}
	for {
		err := flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		switch {
		case err == nil:
			if !stillSameFile(f, lockPath) {
				_ = f.Close()
				return nil, errStatusLockChanged
			}
			return &statusReadLock{f: f}, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			_ = f.Close()
			return nil, errStatusLockBusy
		case errors.Is(err, syscall.ENOLCK), errors.Is(err, syscall.EOPNOTSUPP):
			_ = f.Close()
			return nil, fmt.Errorf("%w: status lock is unsupported: %v", ErrNoLock, err)
		default:
			_ = f.Close()
			return nil, fmt.Errorf("flock status lock %s: %w", lockPath, err)
		}
	}
}

// stillValid reports whether the observations made under this guard belong to
// one stable generation. With a held shared lock, writers were excluded; with
// an absent lock file at start, the file must still be absent, because a writer
// creates it before writing anything.
func (l *statusReadLock) stillValid(lockPath string) bool {
	if l == nil {
		return false
	}
	if l.absent {
		_, err := os.Lstat(lockPath)
		return errors.Is(err, os.ErrNotExist)
	}
	return stillSameFile(l.f, lockPath)
}

// release closes the descriptor, dropping the shared flock.
func (l *statusReadLock) release() {
	if l != nil && l.f != nil {
		_ = l.f.Close()
	}
}
