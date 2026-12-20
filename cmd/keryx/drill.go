// The drill commands exist for the crash drill in docs/runbook/drill.md and for
// nothing else.
//
// Both of them write, so both refuse to run unless HOME and KERYX_STATE_DIR are
// throwaway. The root they are checked against is the directory that holds
// KERYX_STATE_DIR, not the temp dir: TMPDIR=/ is an ancestor of every home and
// every authority, so a root taken from the environment cannot tell a sandbox
// from the real thing. `refresh` can also spend a token, so it refuses without
// --drill and a loopback portal URL. Exit 4 is misuse (PLAN.md §7), and every
// refusal is a way a drill could reach the real credential or the real portal.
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
	"strings"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

const drillUsage = `usage:
  keryx drill refresh --drill --portal-url http://127.0.0.1:8687 [--json]
  keryx drill boot [--json]

Both commands write, so both refuse to run unless KERYX_STATE_DIR is a directory
of its own under the temp dir and HOME (the authority) is inside that same
directory: the authority is $HOME/.hermes/auth.json and the journal is in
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
	root, stateDir, authPath, code := drillPaths(errOut)
	if code != 0 {
		return code
	}
	// Armed only after every refusal: a variable alone must not be enough.
	cred.EnableDrillSeam(root)

	r := &cred.Refresher{AuthPath: authPath, StateDir: stateDir, PortalURL: *portalURL, Client: cred.NewDrillClient()}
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
	root, stateDir, authPath, code := drillPaths(errOut)
	if code != 0 {
		return code
	}
	cred.EnableDrillSeam(root)

	r := &cred.Refresher{AuthPath: authPath, StateDir: stateDir}
	outcome, err := r.Replay()
	return report("boot", r, outcome, err, *asJSON, out, errOut)
}

// drillPaths returns the drill root, the state directory and the authority path,
// or an exit code.
//
// The root is the parent of KERYX_STATE_DIR, and the authority must be inside it.
// That is the shape the runbook already builds — one mktemp -d holding home/ and
// state/ — and it is the only part of the pair the operator chose for this drill.
// The state check keeps a journal from outliving the run; the authority check
// keeps an easy paste (the right KERYX_STATE_DIR, the real HOME) from replacing
// the live credential while every other refusal stays green.
func drillPaths(errOut io.Writer) (root, stateDir, authPath string, code int) {
	stateDir = os.Getenv("KERYX_STATE_DIR")
	if stateDir == "" {
		fmt.Fprintln(errOut, "keryx drill: KERYX_STATE_DIR must be set; it is where the journal lives")
		return "", "", "", 4
	}
	root, err := drillRoot(stateDir)
	if err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", "", 4
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", "", 4
	}
	authPath = filepath.Join(home, ".hermes", "auth.json")
	if err := checkThrowaway("HOME (the authority's directory)", filepath.Dir(authPath), root); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		fmt.Fprintf(errOut, "keryx drill: set HOME to a directory inside %s; docs/runbook/drill.md shows the sandbox\n", root)
		return "", "", "", 4
	}
	if _, err := os.Stat(filepath.Dir(authPath)); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\nkeryx drill: create %s and put the seed authority in it\n", err, filepath.Dir(authPath))
		return "", "", "", 4
	}
	// The directory can be inside the root while auth.json itself is a link out
	// of it: the write replaces the link, but the read follows it, so the seed
	// would be the live credential and the drill would report a rotation of it.
	realAuth, err := cred.Resolve(authPath)
	if err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", "", 4
	}
	if !cred.Within(root, realAuth) {
		fmt.Fprintf(errOut, "keryx drill: %s resolves to %s, outside the drill root %s; the authority must be a file in the sandbox\n", authPath, realAuth, root)
		return "", "", "", 4
	}
	// After the checks, so a refusal leaves nothing behind: a directory created
	// before the refusal is a directory exit 4 did not mean to make.
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", "", 4
	}
	if err := checkJournalChain(authPath, stateDir); err != nil {
		fmt.Fprintf(errOut, "keryx drill: %v\n", err)
		return "", "", "", 4
	}
	return root, stateDir, authPath, 0
}

// checkJournalChain refuses a journal that is neither this authority's chain nor
// a legitimate one-rotation-behind state.
//
// A journal is one rotation behind the authority in the state Replay exists for:
// the answer was written and only the unlink was lost, so the journal names the
// pre-rotation token at the POST's epoch while the authority carries the answer
// at the next epoch. That is legitimate, and the discriminator is the epoch, not
// the fingerprint. A mismatch that is not exactly one rotation behind is a wrong
// pair of HOME and KERYX_STATE_DIR: the resolver would delete the file as stale,
// and the drill refuses instead, because the file is the only record preventing
// a re-POST for the chain that wrote it. A usable witness must name either the
// authority's chain or the journal's pre-rotation chain; without one the old
// epoch-behind rule remains.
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
	if cred.Fingerprint(c.RefreshToken) == j.RefreshFingerprint {
		return nil
	}
	// A legitimate superseded journal is exactly one rotation behind the
	// authority: the answer was written, the unlink was lost, and the rotated
	// token moved the authority one epoch forward. A foreign journal in a
	// mismatched state directory can be any distance behind. When a usable
	// witness exists it must name either the authority's chain or the journal's
	// old chain, and the journal must be exactly one rotation behind; otherwise
	// this is a wrong pair of HOME and KERYX_STATE_DIR. Without a usable
	// witness the old epoch rule (behind the authority) is kept as the only
	// evidence available.
	witness, hasWitness, werr := cred.ReadWitness(stateDir)
	if werr == nil && hasWitness && witness.Fingerprint != "" {
		authFP := cred.Fingerprint(c.RefreshToken)
		if witness.Fingerprint != authFP && witness.Fingerprint != j.RefreshFingerprint {
			return fmt.Errorf(
				"the journal in %s is for refresh chain %s at epoch %s, the authority is %s at epoch %s, and the state witness names a third chain %s at epoch %d; HOME and KERYX_STATE_DIR name different drills",
				stateDir, j.RefreshFingerprint, epochString(true, j.Epoch), authFP, epochString(c.EpochSet, c.Epoch), witness.Fingerprint, witness.Epoch)
		}
		if c.EpochSet && j.Epoch < c.Epoch && c.Epoch-j.Epoch == 1 {
			return nil
		}
		return fmt.Errorf(
			"the journal in %s is for refresh chain %s at epoch %s, the authority is %s at epoch %s, and the state witness is %s at epoch %d; only a journal one rotation behind this state's chain belongs here, so HOME and KERYX_STATE_DIR name different drills",
			stateDir, j.RefreshFingerprint, epochString(true, j.Epoch), authFP, epochString(c.EpochSet, c.Epoch), witness.Fingerprint, witness.Epoch)
	}
	if c.EpochSet && c.Epoch > j.Epoch {
		return nil
	}
	return fmt.Errorf(
		"the journal in %s is for refresh chain %s at epoch %s, and the authority is %s at epoch %s; HOME and KERYX_STATE_DIR name different drills",
		stateDir, j.RefreshFingerprint, epochString(true, j.Epoch), cred.Fingerprint(c.RefreshToken), epochString(c.EpochSet, c.Epoch))
}

// drillRoot is the directory this drill may write into: the parent of the state
// directory the operator named.
//
// It comes from KERYX_STATE_DIR rather than from TMPDIR on purpose. TMPDIR=/ is an
// ancestor of every home directory and every authority, so a root read from the
// environment cannot separate a sandbox from the real thing; the directory that
// holds the state dir is the one path the operator chose for this run. The root
// must be a directory of its own under the temp dir, not the temp root itself:
// two drills sharing /tmp would share one journal.
func drillRoot(stateDir string) (string, error) {
	tmp, err := cred.Resolve(os.TempDir())
	if err != nil {
		return "", err
	}
	root, err := cred.Resolve(filepath.Dir(stateDir))
	if err != nil {
		return "", fmt.Errorf("KERYX_STATE_DIR %q cannot be resolved: %v", stateDir, err)
	}
	if root == tmp || !cred.Within(tmp, root) {
		return "", fmt.Errorf("KERYX_STATE_DIR %q must be a directory inside a directory of its own under %s, not directly in it", stateDir, tmp)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	homeReal, err := cred.Resolve(home)
	if err != nil {
		return "", err
	}
	if cred.Within(homeReal, root) {
		return "", fmt.Errorf("KERYX_STATE_DIR %q is under HOME %s; a drill writes only into a directory it made", stateDir, homeReal)
	}
	// The state directory itself can be a link out of the root even when its
	// parent is inside: the journal would land wherever it points.
	realState, err := cred.Resolve(stateDir)
	if err != nil {
		return "", fmt.Errorf("KERYX_STATE_DIR %q cannot be resolved: %v", stateDir, err)
	}
	if !cred.Within(root, realState) {
		return "", fmt.Errorf("KERYX_STATE_DIR %q resolves to %s, outside the drill root %s; the journal must land inside it", stateDir, realState, root)
	}
	return root, nil
}

// epochString renders an epoch the way the snapshot contract does: "absent" when
// the file carries none, because every runbook row distinguishes the two.
func epochString(set bool, epoch int64) string {
	if !set {
		return "absent"
	}
	return strconv.FormatInt(epoch, 10)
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
		fmt.Fprintf(out, "command: %s\noutcome: %s\nepoch: %s\njournal: %s\n",
			snap.Command, snap.Outcome, epochString(snap.EpochSet, snap.Epoch), snap.Journal)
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
	if !loopbackHost(u) {
		return fmt.Errorf("--portal-url %q is not loopback; a drill must not reach the real portal", raw)
	}
	return nil
}

// loopbackHost reports whether the URL names this machine. One predicate,
// because a login refuses loopback without --drill and a drill requires it; two
// spellings would disagree.
//
// The spellings are the ones a resolver treats as local: "localhost" in any
// case and with a trailing dot, a loopback IP, and the unspecified address
// (dialling 0.0.0.0 or :: reaches this machine).
func loopbackHost(u *url.URL) bool {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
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
