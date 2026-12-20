// `keryx status`: the read-only answer to "what is my state?".
//
// It builds one cred.StatusSnapshot from the authority, journal, witness and
// quarantine, then renders either the grep-friendly text lines or one JSON
// object from that same value. It starts no refresh and never writes. When
// auth.lock exists it takes a non-blocking shared read lock (never creating or
// writing the lock file) so the authority and witness come from one writer
// generation: a status read that could spend the rotating token is how this
// problem started (docs/subsystems/ui.md).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
	"github.com/10xdev4u-alt/keryx/internal/ui"
)

const statusUsage = `usage:
  keryx status [--json]

Reads ~/.hermes/auth.json, the refresh journal, the witness and the quarantine
from disk without refreshing or writing; when auth.lock exists it takes a brief
non-blocking shared read lock and never creates the file. Text mode is at most
twelve lines and stable enough to grep; --json prints the snapshot for the
watchdog.

Exit 0: OK or EXPIRING. Exit 2: absent, UNKNOWN (including state_changing and
lock_unverifiable), QUARANTINED, REGRESSED or CHALLENGE — a human must look.
Exit 4: misuse or an output write error.`

func runStatus(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("keryx status", flag.ContinueOnError)
	fs.SetOutput(errOut)
	asJSON := fs.Bool("json", false, "print one JSON object instead of the text lines")
	if err := fs.Parse(args); err != nil {
		return 4
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "keryx status: unexpected argument %q\n\n%s\n", fs.Arg(0), statusUsage)
		return 4
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(errOut, "keryx status: %v\n", err)
		return 4
	}
	authPath := filepath.Join(home, ".hermes", "auth.json")
	stateDir := cred.StateDir(home)
	snap := cred.ReadStatus(authPath, stateDir, time.Now())

	if *asJSON {
		data, err := ui.RenderJSON(snap)
		if err != nil {
			fmt.Fprintf(errOut, "keryx status: %v\n", err)
			return 4
		}
		if _, err := fmt.Fprint(out, string(data)); err != nil {
			fmt.Fprintf(errOut, "keryx status: %v\n", err)
			return 4
		}
	} else {
		if _, err := fmt.Fprint(out, ui.RenderText(snap, ui.Options{Version: version})); err != nil {
			fmt.Fprintf(errOut, "keryx status: %v\n", err)
			return 4
		}
	}
	return statusExit(snap)
}

// statusExit maps the six states onto PLAN.md §7: 0 while the credential is
// healthy and the ticker owns refresh, 2 for every state a human must decide
// (absent, unknown, quarantined, regressed, challenge). Status is read-only, so
// 3 (already running) and 5 (lock contended) cannot apply to it.
func statusExit(snap cred.StatusSnapshot) int {
	switch snap.State {
	case cred.StateOK, cred.StateExpiring:
		return 0
	default:
		return 2
	}
}
