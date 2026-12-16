// The drill commands exist for the crash drill in docs/runbook/drill.md and for
// nothing else.
//
// Both of them write, so both refuse to run unless HOME and KERYX_STATE_DIR are
// throwaway. `refresh` can also spend a token, so it refuses without --drill and
// a loopback portal URL. Exit 4 is misuse (PLAN.md §7), and every refusal is a
// way a drill could reach the real credential or the real portal.
//
// `boot` cannot spend anything: it replays a journal and never POSTs, and it
// takes no portal for that reason. It still writes the authority when it applies
// an answer, which is why it is held to the same throwaway rule.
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
	"strconv"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

const drillUsage = `usage:
  keryx drill refresh --drill --portal-url http://127.0.0.1:8687 [--json]
  keryx drill boot [--json]

Both commands write, so both refuse to run unless HOME and KERYX_STATE_DIR are
throwaway: the authority is $HOME/.hermes/auth.json and the journal is in
KERYX_STATE_DIR. refresh also requires --drill and a loopback --portal-url,
because it can spend a token. boot replays a journal and never POSTs, so it
needs no portal.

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
	stateDir, authPath, code := drillPaths(errOut)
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
	stateDir, authPath, code := drillPaths(errOut)
	if code != 0 {
		return code
	}

	r := &cred.Refresher{AuthPath: authPath, StateDir: stateDir}
	outcome, err := r.Replay()
	return report("boot", r, outcome, err, *asJSON, out, errOut)
}

// drillPaths returns the state directory and authority path, or an exit code.
//
// Both paths must resolve under the throwaway root, which is the system temp dir
// with the home directory ruled out. The state directory check is what keeps a
// journal from outliving the run; the authority check is what keeps an easy
// paste — the right KERYX_STATE_DIR and the real HOME — from replacing the live
// credential with the stub's tokens while every other refusal stays green.
func drillPaths(errOut io.Writer) (stateDir, authPath string, code int) {
	stateDir = os.Getenv("KERYX_STATE_DIR")
	if stateDir == "" {
		fmt.Fprintln(errOut, "keryx drill: KERYX_STATE_DIR must be set; it is where the journal lives")
		return "", "", 4
	}
	root, err := throwawayRoot()
	if err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", 4
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", 4
	}
	authPath = filepath.Join(home, ".hermes", "auth.json")
	if err := checkThrowaway("HOME (the authority's directory)", filepath.Dir(authPath), root); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		fmt.Fprintln(errOut, "keryx drill: set HOME to a throwaway directory; docs/runbook/drill.md shows the sandbox")
		return "", "", 4
	}
	if err := checkThrowaway("KERYX_STATE_DIR", stateDir, root); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", 4
	}
	if _, err := os.Stat(filepath.Dir(authPath)); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\nkeryx drill: create %s and put the seed authority in it\n", err, filepath.Dir(authPath))
		return "", "", 4
	}
	// After the checks, so a refusal leaves nothing behind: a directory created
	// before the refusal is a directory exit 4 did not mean to make.
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", 4
	}
	if err := checkJournalChain(authPath, stateDir); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", 4
	}
	return stateDir, authPath, 0
}

// checkJournalChain refuses a journal that belongs to a different refresh-token
// chain than the authority. Both variables are throwaway, so the pair can still
// be mismatched, and the resolver treats a journal for another chain as stale —
// it deletes it. The drill can see the mismatch before that happens, and a wrong
// pair of variables should stop the run, not be resolved by it.
func checkJournalChain(authPath, stateDir string) error {
	j, ok, err := cred.ReadJournal(cred.JournalPath(stateDir))
	if err != nil || !ok {
		// An unreadable journal is the operation's error to report, with the
		// snapshot that says "corrupt".
		return nil
	}
	c, err := cred.Read(authPath)
	if err != nil {
		// An absent or unparseable authority is likewise the operation's.
		return nil
	}
	if got := cred.Fingerprint(c.RefreshToken); got != j.RefreshFingerprint {
		return fmt.Errorf(
			"the journal in %s is for refresh chain %s, the authority is %s; HOME and KERYX_STATE_DIR name different drills",
			stateDir, j.RefreshFingerprint, got)
	}
	return nil
}

// throwawayRoot is the containment root: the system temp dir, resolved, and
// refused when it is the home directory or inside it.
//
// TMPDIR=$HOME would otherwise turn every "under the temp dir" check into "under
// HOME", which is the one thing these commands must never accept.
func throwawayRoot() (string, error) {
	tmp, err := cred.Resolve(os.TempDir())
	if err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	homeReal, err := cred.Resolve(home)
	if err != nil {
		return "", err
	}
	if cred.Within(homeReal, tmp) {
		return "", fmt.Errorf("the temp dir %s is the home directory or inside it; a drill cannot tell throwaway from real", tmp)
	}
	return tmp, nil
}

// checkThrowaway refuses a path that does not resolve under root. Resolution
// follows symlinks, so a link under /tmp pointing at a real directory is refused
// for where it points rather than for what it is named.
func checkThrowaway(what, path, root string) error {
	real, err := cred.Resolve(path)
	if err != nil {
		return fmt.Errorf("%s %q cannot be resolved: %v", what, path, err)
	}
	if !cred.Within(root, real) {
		return fmt.Errorf("%s %q is not under %s; a drill writes only where it may be deleted", what, path, root)
	}
	return nil
}

func report(command string, r *cred.Refresher, outcome cred.Outcome, err error, asJSON bool, out, errOut io.Writer) int {
	snap := snapshot(command, r, outcome, err)
	if asJSON {
		if encErr := json.NewEncoder(out).Encode(snap); encErr != nil {
			fmt.Fprintf(errOut, "keryx drill %s: %v\n", command, encErr)
			return 4
		}
	} else {
		// Every row in the runbook distinguishes `absent` from `1`, so the
		// human output has to be able to say it too.
		epoch := "absent"
		if snap.EpochSet {
			epoch = strconv.FormatInt(snap.Epoch, 10)
		}
		fmt.Fprintf(out, "command: %s\noutcome: %s\nepoch: %s\njournal: %s\n", snap.Command, snap.Outcome, epoch, snap.Journal)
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
	j, ok, jErr := cred.ReadJournal(cred.JournalPath(r.StateDir))
	switch {
	case jErr != nil:
		// The file exists and blocks everything; "none" would say the opposite.
		snap.Journal = "corrupt"
	case ok && j.Phase == cred.PhaseAnswered:
		snap.Journal = fmt.Sprintf("answered/%d", j.Status)
	case ok:
		snap.Journal = string(j.Phase)
	}
	return snap
}

// drillExit maps the drill's errors onto PLAN.md §7's codes.
//
// 5 is "safe for a manager to try again": another process holds the lock, or the
// portal refused in a way that provably spent nothing (a 5xx before the grant, a
// 403 from the edge). 2 is "a human decides": the outcome is unknown, a crashed
// process left a journal, the credential is absent, or the portal refused the
// grant.
//
// ErrJournalPending is 2 here even though the daemon may answer 5 for it: the
// daemon can see a peer's lock and know a live refresh is in flight, and this
// command cannot. What it sees is a journal, which a live peer and a crashed run
// leave identically, and restarting into a second POST is how a chain dies.
func drillExit(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, cred.ErrLocked), errors.Is(err, cred.ErrRetryable):
		return 5
	default:
		return 2
	}
}
