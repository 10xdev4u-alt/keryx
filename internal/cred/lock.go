package cred

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
)

// AuthLockPath is the file Hermes flocks for the authority at authPath.
//
// Hermes computes auth_path.with_suffix(".lock") (hermes_cli/auth.py:729), which
// replaces the last extension: ~/.hermes/auth.json becomes ~/.hermes/auth.lock.
// That is the whole interoperability contract, and it is not negotiable: an
// "auth.json.lock" here locks a different inode than the one Hermes locks,
// excludes nobody, and still looks right to every test this package can run
// against itself.
func AuthLockPath(authPath string) string {
	base := filepath.Base(authPath)
	if ext := filepath.Ext(base); ext != "" && ext != base {
		return strings.TrimSuffix(authPath, ext) + ".lock"
	}
	return authPath + ".lock"
}

// WithAuthLock runs fn while holding the authority's lock, which is the only way
// to do anything under it. There is no handle to forget to hold: a caller that
// ignores the error has not run fn, and nothing can redeem a token outside fn.
//
// wait bounds how long to wait for a peer; zero means try once.
func WithAuthLock(authPath string, wait time.Duration, fn func() error) error {
	l, err := acquireLock(AuthLockPath(authPath), wait)
	if err != nil {
		return err
	}
	fnErr := fn()
	relErr := l.release()
	if fnErr != nil {
		if relErr != nil {
			return errors.Join(fnErr, relErr)
		}
		return fnErr
	}
	return relErr
}
