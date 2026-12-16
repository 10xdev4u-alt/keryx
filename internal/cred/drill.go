// The drill seam.
//
// A crash drill has to kill the process at one named instant, and timing a kill
// by hand is a race. This file provides exactly one hook: when KERYX_DRILL_PAUSE
// names an instant, the process announces it and blocks until it is killed at
// that point. It cannot skip a write, reorder one, or return early.
//
// The seam is inert unless the environment names a point, which is why it is a
// read and not an assignment. A test may replace drillBlock to snapshot the disk
// at the instant and continue; that name is in the guard's seam list, so only a
// _test.go may assign it.
package cred

import (
	"fmt"
	"os"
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

// drillPause stops the process at point when DrillPauseEnv names it, and returns
// immediately otherwise.
func drillPause(point string) {
	if os.Getenv(DrillPauseEnv) != point {
		return
	}
	// stderr, not stdout: a drill greps this line out of the run log while the
	// command's own JSON goes to stdout.
	fmt.Fprintf(os.Stderr, "drill pause: %s\n", point)
	drillBlock()
}
