// The drill seam.
//
// A crash drill has to kill the process at one named instant, and timing a kill
// by hand is a race. This file provides exactly one hook: when KERYX_DRILL_PAUSE
// names an instant, the process announces it and blocks until it is killed at
// that point. It cannot skip a write, reorder one, or return early.
//
// Two things must both be true before the hook does anything: a drill must have
// called EnableDrillSeam with its own throwaway root, and the file about to be
// written must be inside that root. The environment variable alone is inert, so
// a stray `export KERYX_DRILL_PAUSE=...` cannot park a live `keryx serve` inside
// writeFileAtomic on the real authority — under any TMPDIR, because the root is
// not read from the environment.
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

// drillRoot is the directory a drill armed the seam for; empty means no drill
// has armed it. Enabled before the refresh starts and read on the same
// goroutine's path, so it needs no lock: arming after a refresh has begun is not
// a supported order.
var drillRoot string

// EnableDrillSeam arms the seam for writes under root, and disarms it when root
// is empty. Only the drill command calls it, after its own path checks; nothing
// in a serving path does, which is what makes DrillPauseEnv inert there.
func EnableDrillSeam(root string) {
	drillRoot = root
}

// drillBlock is what a pause does once it has announced itself. Production
// blocks until the drill's SIGKILL. A test replaces it to read the disk at that
// instant and carry on; assigning it from a non-test file is a guard violation.
var drillBlock = func() {
	for {
		time.Sleep(time.Hour)
	}
}

// drillPause stops the process at point when a drill armed the seam, the
// environment names that point, and path is inside the armed root. Otherwise it
// returns immediately and writes nothing: a daemon must not log a line per
// authority write because someone exported a variable.
func drillPause(point, path string) {
	if drillRoot == "" || os.Getenv(DrillPauseEnv) != point {
		return
	}
	real, err := Resolve(path)
	if err != nil || !Within(drillRoot, real) {
		// A drill is running and its own write is outside the root it armed:
		// that is a bug in the command, and silence would make the drill wait
		// for a line that never comes. A different prefix keeps the drill's
		// `drill pause` wait from matching a pause that did not happen.
		fmt.Fprintf(os.Stderr, "not pausing at %s: %s is outside the drill root %s\n", point, path, drillRoot)
		return
	}
	// stderr, not stdout: a drill greps this line out of the run log while the
	// command's own JSON goes to stdout.
	fmt.Fprintf(os.Stderr, "drill pause: %s\n", point)
	drillBlock()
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
