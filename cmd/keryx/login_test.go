package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
	"github.com/10xdev4u-alt/keryx/internal/drill"
)

// loginJWT is an unsigned token whose payload carries one exp. The store never
// verifies a signature; it reads exp, because that is what the portal's token
// grants.
func loginJWT(exp time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d,"scope":"inference:invoke"}`, exp.Unix())))
	return header + "." + claims + "."
}

// isolateHome points HOME at a fresh directory and clears both state overrides,
// so a test can never write the state directory of the machine it runs on. Every
// test that can reach the store starts here (or at loginSandbox).
func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KERYX_STATE_DIR", "")
	t.Setenv("XDG_STATE_HOME", "")
	return home
}

// loginSandbox is the throwaway layout drillPaths accepts: one directory under
// the temp dir, holding HOME and the state directory.
func loginSandbox(t *testing.T) (home, state string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "home")
	state = filepath.Join(root, "state")
	for _, d := range []string{filepath.Join(home, ".hermes"), state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("KERYX_STATE_DIR", state)
	// KERYX_STATE_DIR wins, but clear the other override too: an ambient
	// XDG_STATE_HOME is how a test once wrote the machine's real witness.
	t.Setenv("XDG_STATE_HOME", "")
	// A test must never start a browser, even on a machine with a display.
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	return home, state
}

type storedNous struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	AgentKey     string `json:"agent_key"`
	ExpiresAt    string `json:"expires_at"`
	Scope        string `json:"scope"`
	Epoch        int64  `json:"credential_epoch"`
}

func readStored(t *testing.T, authPath string) storedNous {
	t.Helper()
	raw, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Providers map[string]json.RawMessage `json:"providers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var nous storedNous
	if err := json.Unmarshal(doc.Providers["nous"], &nous); err != nil {
		t.Fatal(err)
	}
	return nous
}

func runLoginForTest(t *testing.T, stdin string, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	code = runLogin(args, strings.NewReader(stdin), &o, &e)
	return code, o.String(), e.String()
}

func TestLoginPasteStoresTheGrantMirrorAndTheJWTExpiry(t *testing.T) {
	home := isolateHome(t) // no .hermes yet: a first login on a fresh machine
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	grant := fmt.Sprintf(`{"access_token":%q,"refresh_token":"refresh-1","token_type":"Bearer","scope":"inference:invoke"}`,
		loginJWT(exp))

	code, out, errOut := runLoginForTest(t, grant, "--paste")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %s", code, errOut)
	}
	auth := filepath.Join(home, ".hermes", "auth.json")
	got := readStored(t, auth)
	if got.AgentKey != got.AccessToken {
		t.Fatalf("agent_key = %q, access_token = %q: acceptance requires them equal", got.AgentKey, got.AccessToken)
	}
	if want := exp.Format(time.RFC3339); got.ExpiresAt != want {
		t.Fatalf("expires_at = %q, want the JWT exp %q", got.ExpiresAt, want)
	}
	if got.Scope != "inference:invoke" {
		t.Fatalf("scope = %q, want inference:invoke", got.Scope)
	}
	if got.Epoch != 1 {
		t.Fatalf("credential_epoch = %d, want 1", got.Epoch)
	}
	if strings.Contains(out, got.AccessToken) {
		t.Fatal("the success message printed the token; it goes into run logs")
	}
	if !strings.Contains(out, "epoch 1") {
		t.Fatalf("output = %q, want the epoch", out)
	}
	witness := filepath.Join(home, ".local", "state", "keryx", "credential-epoch")
	if got := witnessEpoch(t, witness); got != 1 {
		t.Fatalf("witness epoch = %d, want 1: a login replaces the witness the daemon reads", got)
	}
}

func witnessEpoch(t *testing.T, path string) int64 {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var hw struct {
		Epoch int64 `json:"epoch"`
	}
	if err := json.Unmarshal(raw, &hw); err != nil {
		t.Fatal(err)
	}
	return hw.Epoch
}

func TestLoginPasteRefusesAGrantThatCannotBeRenewed(t *testing.T) {
	home := isolateHome(t)
	code, _, errOut := runLoginForTest(t, `{"access_token":"a","expires_in":3600}`, "--paste")
	if code != 2 {
		t.Fatalf("exit = %d, want 2: %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(home, ".hermes", "auth.json")); !os.IsNotExist(err) {
		t.Fatal("a refused paste wrote the authority")
	}
}

func TestLoginPasteRefusesEmptyInput(t *testing.T) {
	isolateHome(t)
	code, _, errOut := runLoginForTest(t, "", "--paste")
	if code != 4 {
		t.Fatalf("exit = %d, want 4: %s", code, errOut)
	}
	if !strings.Contains(errOut, "read nothing") {
		t.Fatalf("output = %q, want a message about empty input", errOut)
	}
}

func TestLoginDeviceFlowStoresWhatTheStampMinted(t *testing.T) {
	home, _ := loginSandbox(t)
	portal := drill.New()
	defer portal.Close()
	portal.SetDevicePending(1)

	code, out, errOut := runLoginForTest(t, "", "--drill", "--portal-url", portal.URL(), "--no-browser", "--timeout", "30s")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %s", code, errOut)
	}
	if !strings.Contains(out, "DRILL-CODE") {
		t.Fatalf("output = %q, want the user code a human reads out loud", out)
	}
	access, refresh := portal.Tokens()
	got := readStored(t, filepath.Join(home, ".hermes", "auth.json"))
	if got.AccessToken != access || got.RefreshToken != refresh {
		t.Fatalf("stored (%q, %q), portal has (%q, %q)", got.AccessToken, got.RefreshToken, access, refresh)
	}
	if got.AgentKey != got.AccessToken {
		t.Fatal("agent_key does not mirror the access token")
	}
	if polls := portal.Posts(); polls < 2 {
		t.Fatalf("POSTs = %d, want the pending poll and the grant", polls)
	}
}

func TestLoginShowsTheRefusalWhenTheHumanDenies(t *testing.T) {
	loginSandbox(t)
	portal := drill.New()
	defer portal.Close()
	portal.SetDevicePending(0)
	portal.SetDeviceDenied(true)

	code, _, errOut := runLoginForTest(t, "", "--drill", "--portal-url", portal.URL(), "--no-browser", "--timeout", "30s")
	if code != 2 {
		t.Fatalf("exit = %d, want 2: %s", code, errOut)
	}
	if !strings.Contains(errOut, "denied") {
		t.Fatalf("output = %q, want the refusal named", errOut)
	}
}

func TestLoginDrillRefusals(t *testing.T) {
	loginSandbox(t)
	for name, args := range map[string][]string{
		"no portal":    {"--drill", "--paste"},
		"not loopback": {"--drill", "--portal-url", "https://portal.example", "--paste"},
		"plain http":   {"--portal-url", "http://portal.example", "--paste"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, errOut := runLoginForTest(t, "{}", args...)
			if code != 4 {
				t.Fatalf("exit = %d, want 4: %s", code, errOut)
			}
		})
	}
}

func TestLoginReportsAPortalThatDoesNotAnswer(t *testing.T) {
	loginSandbox(t)
	// Port 1 on loopback: a connection that is refused immediately, not a
	// timeout, so the test says what "no answer" costs without waiting.
	code, _, errOut := runLoginForTest(t, "", "--drill", "--portal-url", "http://127.0.0.1:1", "--no-browser", "--timeout", "5s")
	if code != 5 {
		t.Fatalf("exit = %d, want 5 (restartable): %s", code, errOut)
	}
	if !strings.Contains(errOut, "nothing was stored") {
		t.Fatalf("output = %q, want the sentence that stops a re-run", errOut)
	}
}

// TestLoginRefusesALoopbackPortalWithoutDrill: https://localhost passes the
// scheme check, so without this guard it would reach a server on this machine
// and write the real authority. The usage text already said loopback needs
// --drill; the code now enforces it.
func TestLoginRefusesALoopbackPortalWithoutDrill(t *testing.T) {
	// The spellings a resolver treats as local: case and a trailing dot on
	// localhost, both loopback families, and the unspecified address.
	for _, portal := range []string{
		"https://localhost", "https://LOCALHOST.", "https://127.0.0.1:8687",
		"https://[::1]:8687", "https://0.0.0.0:8687", "https://[::]:8687",
	} {
		t.Run(portal, func(t *testing.T) {
			home := isolateHome(t)
			code, _, errOut := runLoginForTest(t,
				`{"access_token":"a","refresh_token":"r","expires_in":3600}`,
				"--portal-url", portal, "--paste")
			if code != 4 {
				t.Fatalf("exit = %d, want 4 (misuse): %s", code, errOut)
			}
			if !strings.Contains(errOut, "loopback") {
				t.Fatalf("output = %q, want the loopback rule named", errOut)
			}
			if _, err := os.Stat(filepath.Join(home, ".hermes", "auth.json")); !os.IsNotExist(err) {
				t.Fatal("a loopback override without --drill wrote the real authority")
			}
		})
	}
}

// TestLoginFailureMapsLockAndPeerErrors separates a fact about the filesystem
// (exit 4, a human has to move something) from a race (exit 5, run it again) and
// from an overridden portal that resolves to this machine (exit 4, use --drill).
func TestLoginFailureMapsLockAndPeerErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"no working flock", cred.ErrNoLock, 4},
		{"wrapped no lock", fmt.Errorf("store: %w", cred.ErrNoLock), 4},
		{"lock file replaced", cred.ErrLockReplaced, 5},
		{"lock held", cred.ErrLocked, 5},
		{"local peer", cred.ErrLocalPeer, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var errOut bytes.Buffer
			if code := loginFailure(c.err, time.Minute, &errOut); code != c.want {
				t.Fatalf("exit = %d, want %d: %s", code, c.want, errOut.String())
			}
			if errOut.Len() == 0 {
				t.Fatal("a refusal printed nothing")
			}
		})
	}
}

// TestEpochExhaustedNamesTheCursor: the error is raised for a witness and for an
// authority at the top of the range, and the command cannot tell which one the
// operator has. The advice therefore has to name both files: naming only the
// witness is a no-op at the existing-authority site, where moving the witness
// changes the refusal not at all.
func TestEpochExhaustedNamesTheCursor(t *testing.T) {
	var errOut bytes.Buffer
	code := loginFailure(fmt.Errorf("%w: the authority is at epoch 9223372036854775807", cred.ErrEpochExhausted), time.Minute, &errOut)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	// The advice line itself, not any line: the error already contains
	// "authority" and the common prefix contains "the authority was not changed",
	// so a whole-output search would pass without the advice naming both.
	var advice string
	for _, line := range strings.Split(errOut.String(), "\n") {
		// A phrase only the advice has: the error line also says "counter cannot
		// advance", so keying on that would let a future error naming both files
		// satisfy the test without any advice.
		if strings.Contains(line, "move the state file") {
			advice = line
		}
	}
	if advice == "" {
		t.Fatalf("no advice about the exhausted counter: %s", errOut.String())
	}
	for _, want := range []string{"witness", "authority", "docs/runbook/login.md"} {
		if !strings.Contains(advice, want) {
			t.Fatalf("advice does not name %q: %s", want, advice)
		}
	}
}
