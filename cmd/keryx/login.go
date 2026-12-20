// `keryx login`: the two ways a human gets a credential into the authority.
//
// The device flow is the normal path: one code, approve it anywhere, and this
// process is already polling. `--paste` is the recovery that needs no network
// from this machine at all: a human runs the portal's two curls somewhere else,
// or copies the token object another client printed, and pastes the answer in.
// Both paths end in cred.StoreLogin, so both are held to the same epoch, lock,
// and refusal rules.
//
// Nothing here prints a token. The code and the URI are safe; the answer is not,
// and a login's output is the thing people paste into an issue when it fails.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

const loginUsage = `usage:
  keryx login [--no-browser] [--paste] [--timeout 15m]
  keryx login --drill --portal-url http://127.0.0.1:8687 [--paste]

Without --paste, this asks the portal for a device code, prints it, and polls
until it is approved. --no-browser never tries to open one; the code works from
any other machine. --paste reads the portal's token answer (or a whole auth.json)
from standard input and stores it with no request at all: it is the recovery for
a machine that cannot reach the portal's browser flow.

--drill needs a throwaway sandbox, the same one docs/runbook/drill.md builds:
HOME and KERYX_STATE_DIR inside one directory under the temp dir. It is the only
way --portal-url may name a loopback portal, because a login writes the authority.`

func runLogin(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("keryx login", flag.ContinueOnError)
	fs.SetOutput(errOut)
	noBrowser := fs.Bool("no-browser", false, "never open a browser")
	paste := fs.Bool("paste", false, "read the portal's answer from stdin; send no request")
	timeout := fs.Duration("timeout", 15*time.Minute, "how long to wait for approval")
	drill := fs.Bool("drill", false, "run against a loopback portal in a throwaway sandbox")
	portalURL := fs.String("portal-url", "", "portal base URL; loopback requires --drill")
	if err := fs.Parse(args); err != nil {
		return 4
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "keryx login: unexpected argument %q\n\n%s\n", fs.Arg(0), loginUsage)
		return 4
	}
	if *timeout <= 0 {
		fmt.Fprintln(errOut, "keryx login: --timeout must be positive")
		return 4
	}

	portal := defaultPortalURL
	if *portalURL != "" {
		portal = *portalURL
	}
	var authPath, stateDir string
	if *drill {
		if *portalURL == "" {
			fmt.Fprintln(errOut, "keryx login: --drill requires --portal-url, so a drill cannot reach the real portal by omission")
			return 4
		}
		if err := loopbackURL(portal); err != nil {
			fmt.Fprintf(errOut, "keryx login: %v\n", err)
			return 4
		}
		root, dir, path, code := drillPaths(errOut)
		if code != 0 {
			return code
		}
		cred.EnableDrillSeam(root)
		authPath, stateDir = path, dir
	} else {
		if *portalURL != "" {
			if err := httpsURL(portal); err != nil {
				fmt.Fprintf(errOut, "keryx login: %v\n", err)
				fmt.Fprintln(errOut, "keryx login: a non-loopback portal must be https; a loopback one is a --drill")
				return 4
			}
			// https://localhost passes the scheme check and reaches a server on
			// this machine, which would write the real authority from a stub. The
			// usage text already says loopback needs --drill; enforce it.
			if u, err := url.Parse(portal); err == nil && loopbackHost(u) {
				fmt.Fprintf(errOut, "keryx login: --portal-url %q is loopback; a loopback portal is a --drill\n", portal)
				return 4
			}
		}
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(errOut, "keryx login: %v\n", err)
			return 4
		}
		authPath = filepath.Join(home, ".hermes", "auth.json")
		stateDir = cred.StateDir(home)
	}

	var (
		grant cred.Credential
		err   error
	)
	if *paste {
		const pasteCap = 1 << 20
		data, readErr := io.ReadAll(io.LimitReader(in, pasteCap+1))
		if readErr != nil {
			fmt.Fprintf(errOut, "keryx login: read the pasted grant: %v\n", readErr)
			return 4
		}
		if len(data) == 0 {
			fmt.Fprintln(errOut, "keryx login: --paste read nothing from standard input")
			return 4
		}
		if len(data) > pasteCap {
			fmt.Fprintf(errOut, "keryx login: the pasted grant is larger than %d bytes; that is not a token\n", pasteCap)
			return 4
		}
		grant, err = cred.ParseLoginGrant(data, time.Now())
	} else {
		// A drill portal is loopback by design; an overridden real one must not
		// reach this machine by a spelling the URL check cannot see.
		grant, err = deviceLogin(portal, *noBrowser, *timeout, out, refuseLocalPeerFor(*drill, *portalURL), *drill)
	}
	if err != nil {
		return loginFailure(err, *timeout, errOut)
	}

	stored, err := cred.StoreLogin(authPath, stateDir, grant, 0, time.Now())
	if err != nil {
		return loginFailure(err, *timeout, errOut)
	}
	fmt.Fprintf(out, "keryx: stored %s at epoch %d; the access token expires %s\n",
		authPath, stored.Epoch, stored.ExpiresAt.UTC().Format(time.RFC3339))
	return 0
}

// refuseLocalPeerFor is the one decision a login makes about the peer check: a
// drill's stub is loopback by design, and only an overridden portal is the one
// that could otherwise be a stub on this machine.
func refuseLocalPeerFor(drill bool, portalOverride string) bool {
	return !drill && portalOverride != ""
}

// deviceLogin runs the RFC 8628 flow and returns the credential it minted.
func deviceLogin(portal string, noBrowser bool, timeout time.Duration, out io.Writer, refuseLocal, drill bool) (cred.Credential, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	flow := &cred.DeviceFlow{PortalURL: portal, RefuseLocalPeer: refuseLocal, Drill: drill}
	code, err := flow.RequestCode(ctx)
	if err != nil {
		return cred.Credential{}, err
	}
	uri := code.VerificationURIComplete
	if uri == "" {
		uri = code.VerificationURI
	}
	fmt.Fprintf(out, "keryx: open %s\n", uri)
	fmt.Fprintf(out, "keryx: and enter the code %s\n", code.UserCode)
	if !noBrowser && hasGraphicalSession() {
		if err := openBrowser(uri); err == nil {
			fmt.Fprintln(out, "keryx: opened a browser; approve there and leave this running")
		}
	}
	fmt.Fprintf(out, "keryx: waiting for approval (code expires in %s)\n", code.ExpiresIn.Round(time.Second))

	return flow.Poll(ctx, code)
}

// loginFailure maps a login error to PLAN.md §7's exit codes, and says what was
// and was not stored. A refusal has stored nothing; the ErrStored* errors report
// a stored credential plus the repair that is still missing, so a caller never
// says "the authority was not changed" about a login that did change it.
func loginFailure(err error, timeout time.Duration, errOut io.Writer) int {
	switch {
	case errors.Is(err, cred.ErrStoredQuarantined):
		fmt.Fprintf(errOut, "keryx login: %v\n", err)
		fmt.Fprintln(errOut, "keryx login: the new credential is stored, but the old quarantine was not removed so it may not be served; clear it per docs/runbook/login.md before serving")
		return 2
	case errors.Is(err, cred.ErrStoredUnwitnessed):
		fmt.Fprintf(errOut, "keryx login: %v\n", err)
		fmt.Fprintln(errOut, "keryx login: the credential is stored and usable; the witness was not written, so a restored .bak is not refused until the directory is writable and a login runs again")
		return 2
	case errors.Is(err, cred.ErrLoginRefused),
		errors.Is(err, cred.ErrDeviceExpired),
		errors.Is(err, cred.ErrDeviceDenied),
		errors.Is(err, cred.ErrUnknown),
		errors.Is(err, cred.ErrEpochRegressed),
		errors.Is(err, cred.ErrEpochExhausted),
		errors.Is(err, cred.ErrUnknownOutcome),
		errors.Is(err, cred.ErrWitnessUnreadable):
		fmt.Fprintf(errOut, "keryx login: %v\nkeryx login: the authority was not changed\n", err)
		// A refusal that names a code is worth one sentence of what to do.
		if errors.Is(err, cred.ErrDeviceDenied) {
			fmt.Fprintln(errOut, "keryx login: approval was refused at the portal; nothing was minted")
		}
		if errors.Is(err, cred.ErrDeviceExpired) {
			fmt.Fprintln(errOut, "keryx login: run `keryx login` again for a fresh code")
		}
		if errors.Is(err, cred.ErrEpochRegressed) {
			fmt.Fprintln(errOut, "keryx login: that chain is already spent; approve a new login, or paste the answer a fresh one minted")
		}
		if errors.Is(err, cred.ErrEpochExhausted) {
			fmt.Fprintln(errOut, "keryx login: the epoch counter cannot advance; move the state file that holds it aside deliberately — the witness for a counter at its last value, or the authority when the authority is the one at the top — see docs/runbook/login.md, and log in again")
		}
		if errors.Is(err, cred.ErrUnknownOutcome) || errors.Is(err, cred.ErrWitnessUnreadable) {
			fmt.Fprintln(errOut, "keryx login: the witness is unreadable, so the store refused rather than guess; see docs/runbook/login.md for the deliberate remedy")
		}
		return 2
	case errors.Is(err, context.DeadlineExceeded):
		fmt.Fprintf(errOut, "keryx login: not approved within %s; nothing was stored\n", timeout)
		fmt.Fprintln(errOut, "keryx login: run `keryx login` again for a fresh code")
		return 2
	case errors.Is(err, cred.ErrNoLock):
		// PLAN.md §7 puts a filesystem without working flock under misuse, not
		// contention: restarting cannot fix it, and exit 5 would hide it in the
		// watchdog's restart history.
		fmt.Fprintf(errOut, "keryx login: %v\n", err)
		fmt.Fprintln(errOut, "keryx login: this filesystem does not provide working flock; move the authority to one that does")
		return 4
	case errors.Is(err, cred.ErrLocalPeer):
		// The URL passed the syntactic check. This one saw the address.
		fmt.Fprintf(errOut, "keryx login: %v\n", err)
		fmt.Fprintln(errOut, "keryx login: an overridden portal must be reachable on the public internet, and this check sees the address actually dialed; a local or private HTTPS proxy is refused too, and a portal on this machine is a --drill")
		return 4
	case errors.Is(err, cred.ErrLockReplaced):
		// A race, not a broken filesystem: the lock we got is on an inode that
		// will not be found again, and the next attempt opens the current one.
		fmt.Fprintf(errOut, "keryx login: %v\n", err)
		fmt.Fprintln(errOut, "keryx login: run it again; the lock file settled")
		return 5
	case errors.Is(err, cred.ErrLocked):
		fmt.Fprintf(errOut, "keryx login: %v\n", err)
		return 5
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) || errors.Is(err, context.Canceled) {
		fmt.Fprintf(errOut, "keryx login: %v\nkeryx login: the portal did not answer; nothing was stored\n", err)
		return 5
	}
	fmt.Fprintf(errOut, "keryx login: %v\n", err)
	return 2
}

// defaultPortalURL is the one live host this program knows. It lives in the
// command, not in internal/cred: the package that owns the credential must be
// runnable against a stub without naming production.
const defaultPortalURL = "https://portal.nousresearch.com"

// httpsURL refuses anything but https, so a mistyped --portal-url cannot send a
// token to a plaintext host.
func httpsURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("--portal-url %q is not a URL: %v", raw, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("--portal-url %q must be an absolute https URL", raw)
	}
	return nil
}

// hasGraphicalSession reports whether opening a browser could reach a display.
// Headless Linux and a session over ssh have neither variable; a login there
// prints the URL, which is the whole point of the device flow.
func hasGraphicalSession() bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return true
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// openBrowser is a variable so a test can prove no process is started. Failure
// is not an error the login reports: the printed URL is the supported path.
var openBrowser = func(uri string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", uri)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", uri)
	default:
		cmd = exec.Command("xdg-open", uri)
	}
	return cmd.Start()
}
