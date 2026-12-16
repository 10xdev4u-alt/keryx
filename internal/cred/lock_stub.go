//go:build !unix || aix || solaris

package cred

import (
	"time"
)

// The daemon is Unix-only: the unit, the flock interoperability with Hermes, and
// the runbook are all Unix. This file lets the package compile everywhere else —
// including aix and solaris, where `unix` is true but syscall.Flock does not
// exist — so a Windows or Solaris build fails at the call with ErrUnsupported
// instead of failing to compile or, worse, proceeding without a lock.

type authLock struct{}

func acquireLock(string, time.Duration) (*authLock, error) { return nil, ErrUnsupported }
func (*authLock) release() error                           { return ErrUnsupported }
func ProveExclusion(string, time.Duration) error           { return ErrUnsupported }
