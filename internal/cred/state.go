// Where the daemon keeps the journal and the witness.
//
// Both a login and the daemon must resolve this the same way: a login that wrote
// a witness somewhere else would store a repair the daemon never reads. The
// resolver is here rather than in the command so there is one implementation,
// and so the daemon that lands in M3 can call it instead of copying it.
package cred

import (
	"os"
	"path/filepath"
)

// StateDir is the state directory for a given home. KERYX_STATE_DIR wins,
// because that is the drill's and the unit's override; then XDG_STATE_HOME;
// then the documented default under the home.
//
// The override is deliberately unvalidated: --drill has already checked that it
// points into a throwaway sandbox, and the daemon is where it is told to be. A
// leftover export after a drill session sends the witness to the sandbox, which
// docs/runbook/login.md tells the operator to expect.
func StateDir(home string) string {
	if dir := os.Getenv("KERYX_STATE_DIR"); dir != "" {
		return dir
	}
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" {
		return filepath.Join(dir, "keryx")
	}
	return filepath.Join(home, ".local", "state", "keryx")
}
