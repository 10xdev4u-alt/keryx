//go:build windows

package cred

import "time"

// Lock exists so the package compiles where the daemon does not run. There is
// no Windows credential path: the unit, the flock interoperability with Hermes,
// and the runbook are all Unix. CI compiles this file to catch an accidental
// import, not to support it.
type Lock struct{}

func AcquireAuthLock(string, time.Duration) (*Lock, error) { return nil, ErrUnsupported }
func (*Lock) Release() error                               { return nil }
func ProveExclusion(string, time.Duration) error           { return ErrUnsupported }
