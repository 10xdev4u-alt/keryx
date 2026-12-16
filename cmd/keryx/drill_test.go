package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
	"github.com/10xdev4u-alt/keryx/internal/drill"
)

// drillHome makes a throwaway HOME with a Hermes-shaped authority and a state
// directory under the system temp dir, which is what the commands insist on.
func drillHome(t *testing.T, access, refresh string) (home, state string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	state = filepath.Join(home, "state")
	t.Setenv("KERYX_STATE_DIR", state)
	if err := os.MkdirAll(filepath.Join(home, ".hermes"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"providers":{"nous":{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","expires_at":%q}}}`,
		access, refresh, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(home, ".hermes", "auth.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, state
}

func authPath(home string) string { return filepath.Join(home, ".hermes", "auth.json") }

func runDrillArgs(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runDrill(args, &out, &errOut)
	return code, out.String()
}

func decode(t *testing.T, out string) map[string]any {
	t.Helper()
	var snap map[string]any
	if err := json.Unmarshal([]byte(out), &snap); err != nil {
		t.Fatalf("output is not JSON: %v (%q)", err, out)
	}
	return snap
}

// TestDrillPositiveControl: the same assertion the runbook's control makes. Two
// refreshes, two POSTs, two epochs, and the second one redeems the token the
// first one wrote rather than the seed it started from.
func TestDrillPositiveControl(t *testing.T) {
	_, _ = drillHome(t, "seed-access", "seed-refresh")
	s := drill.New()
	defer s.Close()
	s.Seed("seed-access", "seed-refresh")

	for want := 1; want <= 2; want++ {
		code, out := runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
		if code != 0 {
			t.Fatalf("refresh %d: exit %d, output %q", want, code, out)
		}
		snap := decode(t, out)
		if got := snap["epoch"]; got != float64(want) {
			t.Fatalf("refresh %d: epoch = %v, want %d", want, got, want)
		}
		if got := int(s.Posts()); got != want {
			t.Fatalf("refresh %d: POSTs = %d, want %d", want, got, want)
		}
		if snap["journal"] != "none" {
			t.Fatalf("refresh %d: journal = %v, want none", want, snap["journal"])
		}
		_, refresh := s.Tokens()
		if got := snap["refresh_fp"]; got != cred.Fingerprint(refresh) {
			t.Fatalf("refresh %d: refresh_fp = %v, want the stub's current token", want, got)
		}
	}
	if s.Revoked() {
		t.Fatal("the chain was revoked: the second refresh presented a spent token")
	}
}

// TestDrillBootCannotPostOnASentJournal: the journal is the whole reason the
// drill exists. Boot takes no portal at all, so a matching sent journal must
// refuse, keep the file, and report a human-action exit.
func TestDrillBootCannotPostOnASentJournal(t *testing.T) {
	_, state := drillHome(t, "seed-access", "seed-refresh")
	s := drill.New()
	defer s.Close()
	s.Seed("seed-access", "seed-refresh")

	if err := cred.WriteJournal(filepath.Join(state, "refresh-inflight.json"), cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              0,
		SentAt:             time.Now(),
		RefreshFingerprint: cred.Fingerprint("seed-refresh"),
	}); err != nil {
		t.Fatal(err)
	}

	code, out := runDrillArgs(t, "boot", "--json")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (human action, do not re-post): %q", code, out)
	}
	if posts := s.Posts(); posts != 0 {
		t.Fatalf("POSTs = %d, want 0", posts)
	}
	snap := decode(t, out)
	if snap["journal"] != "sent" {
		t.Fatalf("journal = %v, want sent", snap["journal"])
	}
	if _, err := os.Stat(filepath.Join(state, "refresh-inflight.json")); err != nil {
		t.Fatalf("the sent journal was removed: %v", err)
	}
}

// TestDrillBootReplaysAnAnsweredJournal is row 3 without the kill: the journal
// carries the answer, the authority is a write behind, and boot finishes the
// refresh without a POST.
func TestDrillBootReplaysAnAnsweredJournal(t *testing.T) {
	home, state := drillHome(t, "old-access", "old-refresh")

	if err := cred.WriteJournal(filepath.Join(state, "refresh-inflight.json"), cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Second),
		AnsweredAt:         time.Now(),
		RefreshFingerprint: cred.Fingerprint("old-refresh"),
		Status:             200,
		Body:               `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","scope":"inference:invoke","expires_in":3600}`,
	}); err != nil {
		t.Fatal(err)
	}

	code, out := runDrillArgs(t, "boot", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %q", code, out)
	}
	snap := decode(t, out)
	if snap["epoch"] != float64(1) {
		t.Fatalf("epoch = %v, want 1", snap["epoch"])
	}
	if snap["outcome"] != string(cred.OutcomeRefreshed) {
		t.Fatalf("outcome = %v, want %q", snap["outcome"], cred.OutcomeRefreshed)
	}
	c, err := cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if c.RefreshToken != "new-refresh" || c.AccessToken != "new-access" {
		t.Fatalf("the journaled answer was not applied: access=%q refresh=%q", c.AccessToken, c.RefreshToken)
	}
	if _, err := os.Stat(filepath.Join(state, "refresh-inflight.json")); !os.IsNotExist(err) {
		t.Fatalf("the journal survived the replay: %v", err)
	}
}

func TestDrillRefusals(t *testing.T) {
	drillHome(t, "a", "r")

	cases := []struct {
		name string
		args []string
	}{
		{"refresh without --drill", []string{"refresh", "--portal-url", "http://127.0.0.1:1"}},
		{"refresh without a portal", []string{"refresh", "--drill"}},
		{"refresh not loopback", []string{"refresh", "--drill", "--portal-url", "https://portal.nousresearch.com"}},
		{"refresh not http", []string{"refresh", "--drill", "--portal-url", "ftp://127.0.0.1:1"}},
		{"boot does not take a portal", []string{"boot", "--portal-url", "http://127.0.0.1:1"}},
		{"unknown subcommand", []string{"dance", "--drill"}},
		{"no subcommand", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _ := runDrillArgs(t, tc.args...)
			if code != 4 {
				t.Fatalf("exit = %d, want 4 (misuse)", code)
			}
		})
	}
}

func TestDrillRefreshRefusesAStateDirOutsideTemp(t *testing.T) {
	drillHome(t, "a", "r")
	// Not under $TMPDIR. The refusal happens before anything is created, so the
	// path does not have to exist.
	t.Setenv("KERYX_STATE_DIR", "/var/lib/keryx-drill-test")
	code, _ := runDrillArgs(t, "refresh", "--drill", "--portal-url", "http://127.0.0.1:1")
	if code != 4 {
		t.Fatalf("exit = %d, want 4: a drill's refresh must write throwaway state", code)
	}
}

func TestDrillNeedsAStateDir(t *testing.T) {
	for _, sub := range []string{"refresh", "boot"} {
		t.Run(sub, func(t *testing.T) {
			drillHome(t, "a", "r")
			t.Setenv("KERYX_STATE_DIR", "")
			code, _ := runDrillArgs(t, sub, "--drill", "--portal-url", "http://127.0.0.1:1")
			if code != 4 {
				t.Fatalf("exit = %d, want 4: the journal needs a directory", code)
			}
		})
	}
}

// TestDrillRefreshOnA500IsRestartable: a refusal that provably spent nothing is
// a retry, not a page. The authority must not move, and the exit code has to say
// "restart" rather than "a human decides".
func TestDrillRefreshOnA500IsRestartable(t *testing.T) {
	home, state := drillHome(t, "seed-access", "seed-refresh")
	s := drill.New()
	defer s.Close()
	s.Seed("seed-access", "seed-refresh")
	s.SetMode(drill.Answer500)

	code, out := runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 5 {
		t.Fatalf("exit = %d, want 5 (restartable, nothing was spent): %q", code, out)
	}
	if posts := s.Posts(); posts != 1 {
		t.Fatalf("POSTs = %d, want 1", posts)
	}
	if s.Revoked() {
		t.Fatalf("the chain was revoked by a refusal that does not rotate")
	}
	c, err := cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if c.RefreshToken != "seed-refresh" || c.EpochSet {
		t.Fatalf("a 500 changed the authority: refresh=%q epoch_set=%v", c.RefreshToken, c.EpochSet)
	}
	if _, err := os.Stat(filepath.Join(state, "refresh-inflight.json")); !os.IsNotExist(err) {
		t.Fatalf("the journal survived a refusal that does not rotate: %v", err)
	}
}

func TestDrillStateDirResolution(t *testing.T) {
	dir := t.TempDir()

	link := filepath.Join(dir, "link-to-etc")
	if err := os.Symlink("/etc", link); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	// A link under the temp dir that points outside it passes every lexical
	// check and writes where it points.
	if err := safeStateDir(link); err == nil {
		t.Fatalf("safeStateDir(%q) = nil, want a refusal: it resolves to %q", link, "/etc")
	}

	// The same shape, but the target is genuinely throwaway, is allowed.
	real := filepath.Join(dir, "real-state")
	good := filepath.Join(dir, "link-to-real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, good); err != nil {
		t.Fatal(err)
	}
	if err := safeStateDir(good); err != nil {
		t.Fatalf("safeStateDir(%q) = %v, want nil", good, err)
	}
}
