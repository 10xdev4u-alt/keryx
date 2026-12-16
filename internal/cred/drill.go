// The drill seam.
//
// A crash drill has to kill the process at one named instant, and timing a kill
// by hand is a race. This file provides exactly one hook: when KERYX_DRILL_PAUSE
// names an instant, the process announces it and blocks until it is killed at
// that point. It cannot skip a write, reorder one, or return early.
//
// The seam only fires for a path under the system temp dir. That is the same rule
// the drill commands enforce on HOME and KERYX_STATE_DIR, and it is why a stray
// `export KERYX_DRILL_PAUSE=...` cannot park a real `keryx serve` in the middle
// of writing the live authority: the live authority is not under /tmp.
//
// A test may replace drillBlock to snapshot the disk at the instant and continue;
// that name is in the guard's seam list, so only a _test.go may assign it.
package cred

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The instants docs/runbook/drill.md kills at. Each name says which file is
// already durable when it fires.
const (
	// PauseBeforeSentJournal is redeem() immediately before the sent journal is
	// written: nothing on disk records the POST that is about to leave.
	PauseBeforeSentJournal = "before-sent-journal"
	// PauseAfterSentJournal is redeem() after sent is durable and before the
	// request leaves.
	PauseAfterSentJournal = "after-sent-journal"
	// PauseAfterAnsweredJournal is redeem() after a 200's answered journal is
	// durable and before the authority is written.
	PauseAfterAnsweredJournal = "after-answered-journal"
	// PauseMidAuthorityWrite is writeFileAtomic after the temp file's fsync and
	// before the rename, for auth.json only.
	PauseMidAuthorityWrite = "mid-authority-write"
)

// DrillPauseEnv names the instant to stop at.
const DrillPauseEnv = "KERYX_DRILL_PAUSE"

// drillBlock is what a pause does once it has announced itself. Production
// blocks until the drill's SIGKILL. A test replaces it to read the disk at that
// instant and carry on; assigning it from a non-test file is a guard violation.
var drillBlock = func() {
	for {
		time.Sleep(time.Hour)
	}
}

// drillPause stops the process at point when DrillPauseEnv names it and path is
// throwaway, and returns immediately otherwise.
func drillPause(point, path string) {
	if os.Getenv(DrillPauseEnv) != point {
		return
	}
	ok, err := UnderTemp(path)
	if err != nil || !ok {
		// Not an error: the environment names a point the caller is not running
		// in. Say so on a different prefix than "drill pause", or a drill whose
		// wait greps for that line would kill at a pause that never happened.
		fmt.Fprintf(os.Stderr, "not pausing at %s: %s is not under the temp dir\n", point, path)
		return
	}
	// stderr, not stdout: a drill greps this line out of the run log while the
	// command's own JSON goes to stdout.
	fmt.Fprintf(os.Stderr, "drill pause: %s\n", point)
	drillBlock()
}

// UnderTemp reports whether path is inside the system temp dir after resolving
// symlinks. A path that does not exist yet resolves through its nearest existing
// parent, so a caller can check before creating anything.
//
// This is the one definition of "throwaway" in the tree: the drill commands use
// it on HOME, KERYX_STATE_DIR and the authority, and the seam uses it on the file
// it is about to write.
func UnderTemp(path string) (bool, error) {
	real, err := Resolve(path)
	if err != nil {
		return false, err
	}
	root, err := Resolve(os.TempDir())
	if err != nil {
		return false, err
	}
	return Within(root, real), nil
}

// Resolve resolves every symlink in path, tolerating components that do not
// exist yet: ascending to the nearest one that does and re-appending the rest.
func Resolve(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return real, nil
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return abs, nil
	}
	realParent, err := Resolve(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(realParent, filepath.Base(abs)), nil
}

// Within reports whether p is root or below it. A prefix comparison would call
// "/tmpfoo" a child of "/tmp".
func Within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
