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
	authPath = strings.TrimRight(authPath, string(filepath.Separator))
	if authPath == "" {
		return ".lock"
	}
	base := filepath.Base(authPath)
	// pathlib treats a leading-dot name as having no suffix, so ".auth" gets
	// one appended rather than replaced.
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if stem == "" {
		stem = base
	}
	// Join, not concatenation: filepath.Dir normalizes the separator and Join
	// keeps a relative authority relative.
	return filepath.Join(filepath.Dir(authPath), stem+".lock")
}

// WithAuthLock runs fn while holding the authority's lock, which is the only way
// to do anything under it. There is no handle to forget to hold: a caller that
// ignores the error has not run fn, and nothing can redeem a token outside fn.
//
// wait bounds how long to wait for a peer; zero means try once.
func WithAuthLock(authPath string, wait time.Duration, fn func() error) (err error) {
	if fn == nil {
		return errors.New("cred: nil critical section")
	}
	l, err := acquireLock(AuthLockPath(authPath), wait)
	if err != nil {
		return err
	}
	// Deferred, not sequential: a panic inside fn must not leave the flock held
	// by the only process that can release it. net/http recovers handler panics,
	// so the process survives and would then blame a peer for its own lock.
	defer func() {
		if relErr := l.release(); relErr != nil {
			err = errors.Join(err, relErr)
		}
	}()
	return fn()
}
