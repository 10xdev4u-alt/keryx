//go:build unix && !linux

package cred

import (
	"errors"
	"syscall"
)

// Non-Linux Unix has no portable stdlib process-start clock. The temp still
// carries the pid, and liveness falls back to process existence: a gone pid is
// provably dead, a live pid is never swept (so pid reuse can delay cleanup,
// never delete a live writer's temp).
func selfWriterIdentity() (boot, start string) {
	return "0", "0"
}

// validStartToken matches selfWriterIdentity's start token on this platform.
func validStartToken(s string) bool { return s == "0" }

func writerLiveness(pid int, boot, start string) tempWriterState {
	if pid <= 0 {
		return writerUnknown
	}
	err := syscall.Kill(pid, 0)
	switch {
	case err == nil, errors.Is(err, syscall.EPERM):
		return writerAlive
	case errors.Is(err, syscall.ESRCH):
		return writerDead
	default:
		return writerUnknown
	}
}
