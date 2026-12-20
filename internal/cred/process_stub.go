//go:build !unix && !windows

package cred

// Platforms without a process-liveness primitive keep every temp: the sweep
// cannot prove the writer is gone, and unknown is not stale.
func selfWriterIdentity() (boot, start string) {
	return "0", "0"
}

// validStartToken matches selfWriterIdentity's start token on this platform.
func validStartToken(s string) bool { return s == "0" }

func writerLiveness(pid int, boot, start string) tempWriterState {
	return writerUnknown
}
