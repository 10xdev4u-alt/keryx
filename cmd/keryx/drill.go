// The drill commands exist for the crash drill in docs/runbook/drill.md and for
// nothing else.
//
// `refresh` can spend a token, so it refuses to run without --drill, a loopback
// portal URL, and a state directory under the system temp dir: exit 4 is misuse
// (PLAN.md §7), and each refusal is a way a drill could reach the real portal.
//
// `boot` cannot spend anything: it replays a journal and never POSTs, and it
// takes no portal for that reason. It needs only the state directory the journal
// lives in, which is why the runbook can call it with no flags at all.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

const drillUsage = `usage:
  keryx drill refresh --drill --portal-url http://127.0.0.1:8687 [--json]
  keryx drill boot [--json]

refresh refuses to run without --drill, a loopback --portal-url, and
KERYX_STATE_DIR under the system temp dir, because it can spend a token.
boot replays the journal in KERYX_STATE_DIR and never POSTs, so it needs neither.

The procedure, with the assertion for each row, is docs/runbook/drill.md.`

// drillSnapshot is what both commands print. It carries fingerprints, never
// tokens: a drill's output goes into a run log that ends up in an issue.
type drillSnapshot struct {
	Command   string `json:"command"`
	Outcome   string `json:"outcome"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	Epoch     int64  `json:"epoch"`
	EpochSet  bool   `json:"epoch_set"`
	RefreshFP string `json:"refresh_fp,omitempty"`
	AccessFP  string `json:"access_fp,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Journal   string `json:"journal"`
}

func runDrill(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, drillUsage)
		return 4
	}
	switch args[0] {
	case "refresh":
		return runDrillRefresh(args[1:], out, errOut)
	case "boot":
		return runDrillBoot(args[1:], out, errOut)
	default:
		fmt.Fprintf(errOut, "keryx drill: unknown subcommand %q\n\n%s\n", args[0], drillUsage)
		return 4
	}
}

func runDrillRefresh(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("keryx drill refresh", flag.ContinueOnError)
	fs.SetOutput(errOut)
	acknowledge := fs.Bool("drill", false, "required: acknowledge that this can spend a token")
	portalURL := fs.String("portal-url", "", "token endpoint base; must be loopback")
	asJSON := fs.Bool("json", false, "print one JSON object instead of a line per field")
	if err := fs.Parse(args); err != nil {
		return 4
	}
	if !*acknowledge {
		fmt.Fprintln(errOut, "keryx drill refresh: --drill is required; without it this command could spend the real credential")
		return 4
	}
	if *portalURL == "" {
		fmt.Fprintln(errOut, "keryx drill refresh: --portal-url is required")
		return 4
	}
	if err := loopbackURL(*portalURL); err != nil {
		fmt.Fprintf(errOut, "keryx drill refresh: %v\n", err)
		return 4
	}
	stateDir, authPath, code := drillPaths(errOut, true)
	if code != 0 {
		return code
	}

	r := &cred.Refresher{AuthPath: authPath, StateDir: stateDir, PortalURL: *portalURL}
	// The drill's refresh is always forced: the point is to redeem a token, not
	// to observe a ticker's due check.
	_, outcome, err := r.Refresh(context.Background(), cred.WhyForce, "")
	return report("refresh", r, outcome, err, *asJSON, out, errOut)
}

func runDrillBoot(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("keryx drill boot", flag.ContinueOnError)
	fs.SetOutput(errOut)
	asJSON := fs.Bool("json", false, "print one JSON object instead of a line per field")
	if err := fs.Parse(args); err != nil {
		return 4
	}
	stateDir, authPath, code := drillPaths(errOut, false)
	if code != 0 {
		return code
	}

	r := &cred.Refresher{AuthPath: authPath, StateDir: stateDir}
	outcome, err := r.Replay()
	return report("boot", r, outcome, err, *asJSON, out, errOut)
}

// drillPaths returns the state directory and authority path. The authority comes
// from HOME, which is what makes a drill throwaway: the runbook sets HOME to a
// sandbox, so nothing here can name the real file by accident. A drill that
// writes needs its state directory under the temp dir, so a stray journal cannot
// outlive the run and confuse the real daemon.
func drillPaths(errOut io.Writer, mustBeThrowaway bool) (stateDir, authPath string, code int) {
	stateDir = os.Getenv("KERYX_STATE_DIR")
	if stateDir == "" {
		fmt.Fprintln(errOut, "keryx drill: KERYX_STATE_DIR must be set; it is where the journal lives")
		return "", "", 4
	}
	if mustBeThrowaway {
		if err := safeStateDir(stateDir); err != nil {
			fmt.Fprintf(errOut, "keryx drill: %v\n", err)
			return "", "", 4
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", 4
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", 4
	}
	return stateDir, filepath.Join(home, ".hermes", "auth.json"), 0
}

func report(command string, r *cred.Refresher, outcome cred.Outcome, err error, asJSON bool, out, errOut io.Writer) int {
	snap := snapshot(command, r, outcome, err)
	if asJSON {
		if encErr := json.NewEncoder(out).Encode(snap); encErr != nil {
			fmt.Fprintf(errOut, "keryx drill %s: %v\n", command, encErr)
			return 4
		}
	} else {
		fmt.Fprintf(out, "command: %s\noutcome: %s\nepoch: %d\njournal: %s\n", snap.Command, snap.Outcome, snap.Epoch, snap.Journal)
		if snap.Error != "" {
			fmt.Fprintf(out, "error: %s\n", snap.Error)
		}
	}
	return drillExit(err)
}

// loopbackURL refuses anything that is not a loopback HTTP endpoint. The drill's
// stub is on loopback and the real portal is not, so this is the guard that
// keeps a drill from redeeming the real token (PLAN.md §9).
func loopbackURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("--portal-url %q is not a URL: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("--portal-url %q is not http or https", raw)
	}
	host := u.Hostname()
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("--portal-url %q is not loopback; a drill must not reach the real portal", raw)
	}
	return nil
}

// safeStateDir refuses a state directory that is not inside the system temp dir.
// The drill writes a journal and a high-water witness; either one outside a
// throwaway directory can outlive the drill and confuse the real daemon.
func safeStateDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	tmp, err := filepath.Abs(os.TempDir())
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(tmp, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("KERYX_STATE_DIR %q is not under %s; a drill's state must be throwaway", dir, tmp)
	}
	return nil
}

func snapshot(command string, r *cred.Refresher, outcome cred.Outcome, err error) drillSnapshot {
	snap := drillSnapshot{
		Command: command,
		Outcome: string(outcome),
		OK:      err == nil,
		Journal: "none",
	}
	if err != nil {
		snap.Error = err.Error()
	}
	if c, readErr := cred.Read(r.AuthPath); readErr == nil {
		snap.Epoch = c.Epoch
		snap.EpochSet = c.EpochSet
		snap.RefreshFP = cred.Fingerprint(c.RefreshToken)
		snap.AccessFP = cred.Fingerprint(c.AccessToken)
		if !c.ExpiresAt.IsZero() {
			snap.ExpiresAt = c.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
		}
	} else if snap.Error == "" {
		snap.Error = readErr.Error()
	}
	if j, ok, jErr := cred.ReadJournal(filepath.Join(r.StateDir, "refresh-inflight.json")); jErr == nil && ok {
		if j.Phase == cred.PhaseAnswered {
			snap.Journal = fmt.Sprintf("answered/%d", j.Status)
		} else {
			snap.Journal = string(j.Phase)
		}
	}
	return snap
}

// drillExit maps the refresh errors onto PLAN.md §7's codes. The default is 2,
// not 5: an outcome this command cannot classify needs a human, and restarting
// into a second POST is the one thing that can revoke the chain.
func drillExit(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, cred.ErrLocked), errors.Is(err, cred.ErrJournalPending):
		return 5
	default:
		return 2
	}
}
