// Package owner enforces one daemon per state directory.
//
// The refresh machinery already guarantees at most one redemption through the
// authority lock and the journal. This is a different promise: one process
// serves the port, holds the state directory, and can be found when it must be
// stopped. Two daemons with the same state directory would still exclude each
// other on auth.lock, but they would race on the journal, on the witness, and on
// whoever gets the next request — and neither would be the answer to "which one
// is running".
//
// The claim is a flock, not the plan's O_EXCL file. O_EXCL leaves the file
// behind after a SIGKILL, so every systemd restart exits 3 with the port closed,
// which is the failure the unit's Restart=on-failure exists to repair. The
// kernel drops a flock when the holder dies, so a stale file costs nothing; the
// pid inside is a message, not the state. ADR 0007 records the substitution.
package owner

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrHeld means another process owns the state directory. It is PLAN.md §7's
// exit 3: starting a second daemon is a stop, not a retry.
var ErrHeld = errors.New("another keryx owns this state directory")

// ErrUnsupported means the platform cannot hold the claim. The daemon is
// Unix-only; this keeps every other target compiling and failing loudly at the
// call instead of serving without a claim.
var ErrUnsupported = errors.New("owner locks are not supported on this platform")

// Path is the claim file for one state directory. It is inside the state
// directory because that is the thing being claimed, and it is never removed:
// unlinking a lock file lets two processes lock different inodes and both
// believe they are alone.
func Path(stateDir string) string {
	return filepath.Join(stateDir, "owner.lock")
}

// Lock is a held claim. Release is safe on a nil Lock.
type Lock struct {
	f *os.File
}

// Release drops the claim. Closing is the release; the path stays so the next
// owner rewrites one small file instead of creating it.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Holder reports the pid recorded in the claim file, or 0 when the file does not
// name one. Call it only after Acquire returned ErrHeld: the pid is written by
// the holder after its flock succeeds, so it is the live owner's, and a pid read
// from an unheld file is a previous process that has nothing to do with it.
func Holder(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}
