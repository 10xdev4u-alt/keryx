package main

import (
	"bytes"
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

// drillHome builds the runbook's sandbox: one throwaway directory holding home/
// and state/ as siblings, so the root of the pair is the directory the drill
// made rather than the home it will write into.
func drillHome(t *testing.T, access, refresh string) (home, state string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "home")
	state = filepath.Join(root, "state")
	t.Setenv("HOME", home)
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

func runDrillOut(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runDrill(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func runDrillArgs(t *testing.T, args ...string) (int, string) {
	t.Helper()
	code, out, _ := runDrillOut(t, args...)
	return code, out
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

	writeSent(t, state, "seed-refresh")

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
	if _, err := os.Stat(cred.JournalPath(state)); err != nil {
		t.Fatalf("the sent journal was removed: %v", err)
	}
}

// TestDrillRefreshOnASentJournalIsAHumanDecision: a crashed run and a live peer
// leave the same file, and a drill sees no peer. Restarting into it would be a
// second POST, so the drill answers 2, not 5.
func TestDrillRefreshOnASentJournalIsAHumanDecision(t *testing.T) {
	home, state := drillHome(t, "seed-access", "seed-refresh")
	s := drill.New()
	defer s.Close()
	s.Seed("seed-access", "seed-refresh")

	writeSent(t, state, "seed-refresh")

	code, out, errOut := runDrillOut(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (a human decides, never a restart): %q %q", code, out, errOut)
	}
	if posts := s.Posts(); posts != 0 {
		t.Fatalf("POSTs = %d, want 0", posts)
	}
	if _, err := os.Stat(cred.JournalPath(state)); err != nil {
		t.Fatalf("the sent journal was removed: %v", err)
	}
	c, err := cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if c.RefreshToken != "seed-refresh" {
		t.Fatalf("the authority moved: refresh=%q", c.RefreshToken)
	}
}

func writeSent(t *testing.T, state, refresh string) {
	t.Helper()
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cred.WriteJournal(cred.JournalPath(state), cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              0,
		SentAt:             time.Now(),
		RefreshFingerprint: cred.Fingerprint(refresh),
	}); err != nil {
		t.Fatal(err)
	}
}

// TestDrillBootReplaysAnAnsweredJournal is row 3 without the kill: the journal
// carries the answer, the authority is a write behind, and boot finishes the
// refresh without a POST.
func TestDrillBootReplaysAnAnsweredJournal(t *testing.T) {
	home, state := drillHome(t, "old-access", "old-refresh")

	if err := cred.WriteJournal(cred.JournalPath(state), cred.Journal{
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

	code, out, errOut := runDrillOut(t, "boot", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %q %q", code, out, errOut)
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
	if _, err := os.Stat(cred.JournalPath(state)); !os.IsNotExist(err) {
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

// realHome is the home this process started with, before a test points HOME at a
// sandbox. It is the path a drill must refuse, and it is never written to.
func realHome(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home directory: %v", err)
	}
	return home
}

// seedAuthority writes the authority with the epoch Keryx would have written, so
// a test can build the "the write landed, the unlink was lost" state.
func seedAuthority(t *testing.T, home, access, refresh string, epoch int64) {
	t.Helper()
	body := fmt.Sprintf(`{"providers":{"nous":{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","expires_at":%q,"credential_epoch":%d}}}`,
		access, refresh, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), epoch)
	if err := os.WriteFile(authPath(home), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDrillRefusesAStateDirOutsideTheSandbox: the refusal must happen before the
// directory is created, and it must be the refusal rather than a failed create.
// A path under the real home is both creatable and outside the sandbox; the
// earlier version of this test used /var/lib, which fails for the wrong reason.
func TestDrillRefusesAStateDirOutsideTheSandbox(t *testing.T) {
	outside := filepath.Join(realHome(t), ".cache", fmt.Sprintf("keryx-drill-test-%d", time.Now().UnixNano()))
	drillHome(t, "a", "r")
	t.Setenv("KERYX_STATE_DIR", outside)

	code, _, errOut := runDrillOut(t, "refresh", "--drill", "--portal-url", "http://127.0.0.1:1")
	if code != 4 {
		t.Fatalf("exit = %d, want 4: a drill's refresh must write throwaway state", code)
	}
	if !strings.Contains(errOut, "KERYX_STATE_DIR") {
		t.Fatalf("the refusal did not name the state dir: %q", errOut)
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("the refusal created %s: exit 4 must not write", outside)
	}
}

// TestDrillRefusesTheRealAuthority is M1 from the review: the right state
// directory and the real HOME keeps every other refusal green while the drill
// replaces the live credential with the stub's tokens.
func TestDrillRefusesTheRealAuthority(t *testing.T) {
	home := realHome(t)
	t.Setenv("HOME", home)
	t.Setenv("KERYX_STATE_DIR", t.TempDir())

	code, _, errOut := runDrillOut(t, "boot")
	if code != 4 {
		t.Fatalf("exit = %d, want 4: a drill may not write the real authority", code)
	}
	if !strings.Contains(errOut, "HOME") {
		t.Fatalf("the refusal did not name HOME: %q", errOut)
	}
}

// TestDrillRefusesTheRealAuthorityWhenTMPDIRIsRoot is round 2's M1: a root read
// from TMPDIR made "/" the sandbox and accepted everything. The root is the
// state directory's parent now, so the variable cannot widen it.
func TestDrillRefusesTheRealAuthorityWhenTMPDIRIsRoot(t *testing.T) {
	home := realHome(t)
	state := filepath.Join(t.TempDir(), "state")
	t.Setenv("TMPDIR", "/")
	t.Setenv("HOME", home)
	t.Setenv("KERYX_STATE_DIR", state)

	code, _, errOut := runDrillOut(t, "boot")
	if code != 4 {
		t.Fatalf("exit = %d, want 4: TMPDIR=/ must not make the real home throwaway", code)
	}
	if !strings.Contains(errOut, "HOME") {
		t.Fatalf("the refusal did not name HOME: %q", errOut)
	}
}

func TestDrillNeedsAStateDir(t *testing.T) {
	// boot takes no other flag, so an empty KERYX_STATE_DIR is the only thing
	// that can refuse it.
	t.Run("boot", func(t *testing.T) {
		drillHome(t, "a", "r")
		t.Setenv("KERYX_STATE_DIR", "")
		code, _, errOut := runDrillOut(t, "boot")
		if code != 4 {
			t.Fatalf("exit = %d, want 4: the journal needs a directory", code)
		}
		if !strings.Contains(errOut, "KERYX_STATE_DIR") {
			t.Fatalf("the refusal did not name the variable: %q", errOut)
		}
	})
	t.Run("refresh", func(t *testing.T) {
		drillHome(t, "a", "r")
		t.Setenv("KERYX_STATE_DIR", "")
		code, _ := runDrillArgs(t, "refresh", "--drill", "--portal-url", "http://127.0.0.1:1")
		if code != 4 {
			t.Fatalf("exit = %d, want 4: the journal needs a directory", code)
		}
	})
}

// TestDrillRefreshOnA500KeepsPossiblySpentJournal: a 500 before rotation is
// still durable uncertainty, because the client cannot prove from a status
// alone that the token was unspent. The drill exits 5, the authority does not
// move, the answered journal stays, and a second refresh or boot refuses
// without another POST. A new login replaces the refresh token, makes the old
// journal stale, and lets the new grant refresh.
func TestDrillRefreshOnA500KeepsPossiblySpentJournal(t *testing.T) {
	home, state := drillHome(t, "seed-access", "seed-refresh")
	s := drill.New()
	defer s.Close()
	s.Seed("seed-access", "seed-refresh")
	s.SetMode(drill.Answer500)

	code, out := runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 5 {
		t.Fatalf("exit = %d, want 5 (retryable classification): %q", code, out)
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
	jpath := cred.JournalPath(state)
	j, ok, jerr := cred.ReadJournal(jpath)
	if jerr != nil || !ok || j.Phase != cred.PhaseAnswered || j.Status != 500 || j.RefreshFingerprint != cred.Fingerprint("seed-refresh") {
		t.Fatalf("journal = %+v ok=%v err=%v, want answered/500 kept", j, ok, jerr)
	}

	// Immediate retry refuses from the kept journal with zero POSTs.
	code, out = runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 5 {
		t.Fatalf("second refresh exit = %d, want 5: %q", code, out)
	}
	code, out = runDrillArgs(t, "boot", "--json")
	if code != 5 {
		t.Fatalf("boot exit = %d, want 5: %q", code, out)
	}
	if posts := s.Posts(); posts != 1 {
		t.Fatalf("POSTs after retry/boot = %d, want 1", posts)
	}
	if s.Revoked() {
		t.Fatal("the chain was revoked on retry/boot of an answered possibly-spent journal")
	}
	if j, ok, jerr := cred.ReadJournal(jpath); jerr != nil || !ok || j.Status != 500 {
		t.Fatalf("journal after retry/boot = %+v ok=%v err=%v, want answered/500 kept", j, ok, jerr)
	}

	// A new login replaces the grant; its refresh token makes the old journal
	// stale, so the next refresh proceeds and removes it.
	if _, err := cred.StoreLogin(authPath(home), state, cred.Credential{
		AccessToken:  "login-access",
		RefreshToken: "login-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    time.Now().Add(time.Hour),
	}, 0, time.Now()); err != nil {
		t.Fatalf("StoreLogin: %v", err)
	}
	s.Seed("login-access", "login-refresh")
	s.SetMode(drill.Rotate)
	code, out = runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 0 {
		t.Fatalf("refresh after new login exit = %d, want 0: %q", code, out)
	}
	if posts := s.Posts(); posts != 2 {
		t.Fatalf("POSTs after new login refresh = %d, want 2 (one refusal + one refresh)", posts)
	}
	if _, ok, jerr := cred.ReadJournal(jpath); jerr != nil || ok {
		t.Fatalf("journal after new login refresh: ok=%v err=%v, want stale file removed", ok, jerr)
	}
	c, err = cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	stubAccess, stubRefresh := s.Tokens()
	if c.AccessToken != stubAccess || c.RefreshToken != stubRefresh {
		t.Fatalf("authority after new login refresh = access %q refresh %q, want the stub's pair", c.AccessToken, c.RefreshToken)
	}
	if c.Epoch != 2 || !c.EpochSet {
		t.Fatalf("epoch = %d set=%v, want 2 (login epoch 1 + refresh)", c.Epoch, c.EpochSet)
	}
	if s.Revoked() {
		t.Fatal("the chain was revoked after the new login")
	}
}

// TestDrillRefreshOn500AfterKeepsPossiblySpentJournal: 500after rotates and then
// answers 500. The answered journal must keep the retry from re-POSTing the
// spent token: the first refresh exits 5, the authority stays at the seed,
// retry and boot make zero POSTs, the chain is not revoked, and a new login
// lets the new grant refresh.
func TestDrillRefreshOn500AfterKeepsPossiblySpentJournal(t *testing.T) {
	home, state := drillHome(t, "seed-access", "seed-refresh")
	s := drill.New()
	defer s.Close()
	s.Seed("seed-access", "seed-refresh")
	s.SetMode(drill.Answer500After)

	code, out := runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 5 {
		t.Fatalf("exit = %d, want 5 (retryable classification): %q", code, out)
	}
	if posts := s.Posts(); posts != 1 {
		t.Fatalf("POSTs = %d, want 1", posts)
	}
	if s.Revoked() {
		t.Fatal("the chain was revoked by the first 500after answer")
	}
	stubAccess, stubRefresh := s.Tokens()
	if stubRefresh == "seed-refresh" {
		t.Fatal("500after did not rotate the stub's chain")
	}
	c, err := cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if c.RefreshToken != "seed-refresh" || c.EpochSet {
		t.Fatalf("a 500after changed the authority: refresh=%q epoch_set=%v", c.RefreshToken, c.EpochSet)
	}
	jpath := cred.JournalPath(state)
	j, ok, jerr := cred.ReadJournal(jpath)
	if jerr != nil || !ok || j.Phase != cred.PhaseAnswered || j.Status != 500 || j.RefreshFingerprint != cred.Fingerprint("seed-refresh") {
		t.Fatalf("journal = %+v ok=%v err=%v, want answered/500 kept", j, ok, jerr)
	}

	// Immediate retry and boot must not POST the spent seed token again.
	code, out = runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 5 {
		t.Fatalf("second refresh exit = %d, want 5: %q", code, out)
	}
	code, out = runDrillArgs(t, "boot", "--json")
	if code != 5 {
		t.Fatalf("boot exit = %d, want 5: %q", code, out)
	}
	if posts := s.Posts(); posts != 1 {
		t.Fatalf("POSTs after retry/boot = %d, want 1 (the spent token was re-POSTed)", posts)
	}
	if s.Revoked() {
		t.Fatal("the chain was revoked: the retry re-POSTed the spent token")
	}
	if gotAccess, gotRefresh := s.Tokens(); gotAccess != stubAccess || gotRefresh != stubRefresh {
		t.Fatalf("the stub chain moved after retry/boot: %q/%q, want %q/%q", gotAccess, gotRefresh, stubAccess, stubRefresh)
	}
	if j, ok, jerr := cred.ReadJournal(jpath); jerr != nil || !ok || j.Status != 500 {
		t.Fatalf("journal after retry/boot = %+v ok=%v err=%v, want answered/500 kept", j, ok, jerr)
	}

	// A new login replaces the grant; the stale journal is discarded and the
	// new chain refreshes normally.
	if _, err := cred.StoreLogin(authPath(home), state, cred.Credential{
		AccessToken:  "login-access",
		RefreshToken: "login-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    time.Now().Add(time.Hour),
	}, 0, time.Now()); err != nil {
		t.Fatalf("StoreLogin: %v", err)
	}
	s.Seed("login-access", "login-refresh")
	s.SetMode(drill.Rotate)
	code, out = runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 0 {
		t.Fatalf("refresh after new login exit = %d, want 0: %q", code, out)
	}
	if posts := s.Posts(); posts != 2 {
		t.Fatalf("POSTs after new login refresh = %d, want 2", posts)
	}
	if _, ok, jerr := cred.ReadJournal(jpath); jerr != nil || ok {
		t.Fatalf("journal after new login refresh: ok=%v err=%v, want stale file removed", ok, jerr)
	}
	c, err = cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	stubAccess, stubRefresh = s.Tokens()
	if c.AccessToken != stubAccess || c.RefreshToken != stubRefresh {
		t.Fatalf("authority after new login refresh = access %q refresh %q, want the stub's pair", c.AccessToken, c.RefreshToken)
	}
	if s.Revoked() {
		t.Fatal("the chain was revoked after the new login")
	}
}

// TestDrillRefreshOn428IsAChallengeKillCriterion: a 428 is neither retryable
// nor a dead grant. The drill exits 2, the authority is untouched, and the
// answered 428 journal remains as the durable CHALLENGE state.
func TestDrillRefreshOn428IsAChallengeKillCriterion(t *testing.T) {
	home, state := drillHome(t, "seed-access", "seed-refresh")
	s := drill.New()
	defer s.Close()
	s.Seed("seed-access", "seed-refresh")
	s.SetMode(drill.Answer428)

	code, out := runDrillArgs(t, "refresh", "--drill", "--portal-url", s.URL(), "--json")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (kill criterion, human decides): %q", code, out)
	}
	if posts := s.Posts(); posts != 1 {
		t.Fatalf("POSTs = %d, want 1", posts)
	}
	c, err := cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if c.RefreshToken != "seed-refresh" || c.EpochSet {
		t.Fatalf("a 428 changed the authority: refresh=%q epoch_set=%v", c.RefreshToken, c.EpochSet)
	}
	j, ok, jerr := cred.ReadJournal(cred.JournalPath(state))
	if jerr != nil || !ok || j.Phase != cred.PhaseAnswered || j.Status != 428 {
		t.Fatalf("journal = %+v ok=%v err=%v; want the 428 answer kept", j, ok, jerr)
	}
}

// TestDrillBootAppliesTheJournalBeforeIt is round 2's M2: the answer was written
// and only the unlink was lost, so the authority carries the answer's chain at
// the next epoch while the journal names the pre-rotation token. That is the
// state Replay exists for; the drill must not refuse it.
func TestDrillBootAppliesTheJournalBeforeIt(t *testing.T) {
	home, state := drillHome(t, "old-access", "old-refresh")
	seedAuthority(t, home, "new-access", "new-refresh", 1)
	// The apply writes the witness for the new chain; the lost-unlink journal
	// still names the pre-rotation token.
	seedWitnessFile(t, state, 1, cred.Fingerprint("new-refresh"))

	if err := cred.WriteJournal(cred.JournalPath(state), cred.Journal{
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

	code, out, errOut := runDrillOut(t, "boot", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %q %q", code, out, errOut)
	}
	snap := decode(t, out)
	if snap["epoch"] != float64(1) {
		t.Fatalf("epoch = %v, want 1", snap["epoch"])
	}
	// The authority at epoch 1 carries the answer's rotated token while the
	// journal is still at epoch 0 with the pre-refresh fingerprint. That is an
	// already-applied rotating answer: boot reports already_applied and retires
	// the journal without rewriting the authority or losing the witness.
	if snap["outcome"] != string(cred.OutcomeAlreadyApplied) {
		t.Fatalf("outcome = %v, want %q", snap["outcome"], cred.OutcomeAlreadyApplied)
	}
	if _, err := os.Stat(cred.JournalPath(state)); !os.IsNotExist(err) {
		t.Fatalf("the superseded journal survived: %v", err)
	}
	c, err := cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessToken != "new-access" || c.RefreshToken != "new-refresh" {
		t.Fatalf("the authority was rewritten: access=%q refresh=%q", c.AccessToken, c.RefreshToken)
	}
}

// TestDrillBootDiscardsASentJournalTheAuthorityMovedPast: a peer rotated after
// this POST was sent, so the same token is on disk at a later epoch and the POST
// provably was not accepted. The resolver discards the file; boot must too.
func TestDrillBootDiscardsASentJournalTheAuthorityMovedPast(t *testing.T) {
	home, state := drillHome(t, "old-access", "old-refresh")
	seedAuthority(t, home, "new-access", "new-refresh", 1)
	seedWitnessFile(t, state, 1, cred.Fingerprint("new-refresh"))
	writeSent(t, state, "old-refresh")

	code, out, errOut := runDrillOut(t, "boot", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %q %q", code, out, errOut)
	}
	if _, err := os.Stat(cred.JournalPath(state)); !os.IsNotExist(err) {
		t.Fatalf("the superseded journal survived: %v", err)
	}
	if got := decode(t, out)["epoch"]; got != float64(1) {
		t.Fatalf("epoch = %v, want 1", got)
	}
}

// TestDrillRefusesAJournalForAnotherChain: one state directory and one authority
// that disagree are a wrong pair of variables. The resolver would delete the
// journal as stale; the drill stops instead, because the file is the only record
// preventing a re-POST for the chain it belongs to.
func TestDrillRefusesAJournalForAnotherChain(t *testing.T) {
	_, state := drillHome(t, "chain-a-access", "chain-a-refresh")
	writeSent(t, state, "chain-b-refresh")

	code, _, errOut := runDrillOut(t, "boot")
	if code != 4 {
		t.Fatalf("exit = %d, want 4: a journal for another chain is a wrong pair of paths", code)
	}
	if !strings.Contains(errOut, "different drills") {
		t.Fatalf("the refusal did not explain the mismatch: %q", errOut)
	}
	if _, err := os.Stat(cred.JournalPath(state)); err != nil {
		t.Fatalf("the refusal removed the other chain's journal: %v", err)
	}
}

// seedWitnessFile writes the witness format the daemon reads for stateDir.
func seedWitnessFile(t *testing.T, stateDir string, epoch int64, fp string) {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`{"epoch":%d,"refresh_fingerprint":%q}`+"\n", epoch, fp)
	if err := os.WriteFile(filepath.Join(stateDir, "credential-epoch"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestCheckJournalChainUsesTheWitness pins the discriminator table: a witness
// naming the journal's chain makes a behind-the-authority journal legitimate,
// while a witness naming a different chain makes it a wrong HOME/state pair
// even when its epoch is behind. Without a usable witness the old epoch rule
// still applies.
func TestCheckJournalChainUsesTheWitness(t *testing.T) {
	const authRefresh, journalRefresh, otherRefresh = "auth-refresh", "journal-refresh", "other-refresh"
	authFP := cred.Fingerprint(authRefresh)
	journalFP := cred.Fingerprint(journalRefresh)
	otherFP := cred.Fingerprint(otherRefresh)
	type witnessCase struct {
		set     bool
		epoch   int64
		fp      string
		corrupt bool
	}
	cases := []struct {
		name         string
		journalFP    string
		journalEpoch int64
		authEpoch    int64
		witness      witnessCase
		wantErr      bool
	}{
		{"authority chain", authFP, 0, 3, witnessCase{set: true, epoch: 3, fp: authFP}, false},
		{"foreign behind, no witness keeps epoch rule", journalFP, 0, 3, witnessCase{}, false},
		{"foreign behind, witness names authority", journalFP, 0, 3, witnessCase{set: true, epoch: 3, fp: authFP}, true},
		{"foreign behind, witness names journal chain", journalFP, 0, 3, witnessCase{set: true, epoch: 0, fp: journalFP}, true},
		{"foreign behind, witness names another", journalFP, 0, 3, witnessCase{set: true, epoch: 2, fp: otherFP}, true},
		{"one rotation behind, witness names authority", journalFP, 0, 1, witnessCase{set: true, epoch: 1, fp: authFP}, false},
		{"one rotation behind, witness names journal chain", journalFP, 0, 1, witnessCase{set: true, epoch: 0, fp: journalFP}, false},
		{"one rotation behind, witness names a third chain", journalFP, 0, 1, witnessCase{set: true, epoch: 1, fp: otherFP}, true},
		{"foreign ahead, no witness", journalFP, 5, 3, witnessCase{}, true},
		{"foreign ahead, witness names journal chain", journalFP, 5, 3, witnessCase{set: true, epoch: 1, fp: journalFP}, true},
		{"legacy witness without fingerprint", journalFP, 0, 3, witnessCase{set: true, epoch: 3, fp: ""}, false},
		{"unreadable witness falls back to epoch rule", journalFP, 0, 3, witnessCase{set: true, corrupt: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, state := drillHome(t, "auth-access", authRefresh)
			seedAuthority(t, home, "auth-access", authRefresh, tc.authEpoch)
			if tc.witness.set {
				if tc.witness.corrupt {
					if err := os.MkdirAll(state, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte("not json"), 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					seedWitnessFile(t, state, tc.witness.epoch, tc.witness.fp)
				}
			}
			if err := cred.WriteJournal(cred.JournalPath(state), cred.Journal{
				Phase:              cred.PhaseSent,
				Epoch:              tc.journalEpoch,
				SentAt:             time.Now(),
				RefreshFingerprint: tc.journalFP,
			}); err != nil {
				t.Fatal(err)
			}
			err := checkJournalChain(authPath(home), state)
			if tc.wantErr {
				if err == nil {
					t.Fatal("checkJournalChain returned nil, want refusal")
				}
				for _, want := range []string{tc.journalFP, authFP} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("refusal %q does not name chain %s", err, want)
					}
				}
			} else if err != nil {
				t.Fatalf("checkJournalChain = %v, want allowed", err)
			}
		})
	}
}

// TestDrillRefusesAForeignJournalBehindTheAuthorityEpoch: the witness names the
// authority's chain, so a behind-the-authority journal for another chain is a
// wrong HOME/KERYX_STATE_DIR pair, refused and left on disk.
func TestDrillRefusesAForeignJournalBehindTheAuthorityEpoch(t *testing.T) {
	home, state := drillHome(t, "old-access", "old-refresh")
	seedAuthority(t, home, "new-access", "new-refresh", 3)
	seedWitnessFile(t, state, 3, cred.Fingerprint("new-refresh"))
	writeSent(t, state, "old-refresh")

	code, _, errOut := runDrillOut(t, "boot")
	if code != 4 {
		t.Fatalf("exit = %d, want 4 for a foreign journal behind the authority: %q", code, errOut)
	}
	if !strings.Contains(errOut, "different drills") {
		t.Fatalf("the refusal did not explain the mismatch: %q", errOut)
	}
	for _, want := range []string{cred.Fingerprint("old-refresh"), cred.Fingerprint("new-refresh")} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("the refusal did not name both chains (%s missing): %q", want, errOut)
		}
	}
	if _, err := os.Stat(cred.JournalPath(state)); err != nil {
		t.Fatalf("the refusal removed the foreign journal: %v", err)
	}
}

// TestDrillBootWithUnreadableWitnessReportsItAsState: checkJournalChain does
// not guess from a witness it cannot read; the normal replay path reports
// ErrWitnessUnreadable as exit 2 and leaves the journal alone.
func TestDrillBootWithUnreadableWitnessReportsItAsState(t *testing.T) {
	home, state := drillHome(t, "old-access", "old-refresh")
	seedAuthority(t, home, "new-access", "new-refresh", 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeSent(t, state, "old-refresh")

	code, _, errOut := runDrillOut(t, "boot")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 for an unreadable witness: %q", code, errOut)
	}
	if _, err := os.Stat(cred.JournalPath(state)); err != nil {
		t.Fatalf("the journal was removed despite the unreadable witness: %v", err)
	}
}

// TestDrillReportsACorruptJournal: the file exists and blocks everything, so the
// snapshot must not say "none".
func TestDrillReportsACorruptJournal(t *testing.T) {
	_, state := drillHome(t, "a", "r")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cred.JournalPath(state), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runDrillOut(t, "boot", "--json")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (a human decides): %q", code, out)
	}
	if got := decode(t, out)["journal"]; got != "corrupt" {
		t.Fatalf("journal = %v, want corrupt", got)
	}
}

// TestDrillHumanOutputSaysAbsent: every runbook row distinguishes `absent` from
// `1`, so the text output has to be able to say it.
func TestDrillHumanOutputSaysAbsent(t *testing.T) {
	drillHome(t, "a", "r")

	code, out, errOut := runDrillOut(t, "boot")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %q %q", code, out, errOut)
	}
	if !strings.Contains(out, "epoch: absent") {
		t.Fatalf("text output cannot say absent: %q", out)
	}
}

// TestThrowawayPaths: the containment rule follows symlinks, the root is the
// state directory's parent, and that parent may be neither the temp root itself
// nor anything under HOME.
func TestThrowawayPaths(t *testing.T) {
	dir := t.TempDir()
	root, err := cred.Resolve(dir)
	if err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "link-to-etc")
	if err := os.Symlink("/etc", link); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if err := checkThrowaway("state", link, root); err == nil {
		t.Fatalf("checkThrowaway(%q) = nil, want a refusal: it resolves to /etc", link)
	}

	real := filepath.Join(dir, "real-state")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "link-to-real")
	if err := os.Symlink(real, good); err != nil {
		t.Fatal(err)
	}
	if err := checkThrowaway("state", good, root); err != nil {
		t.Fatalf("checkThrowaway(%q) = %v, want nil", good, err)
	}

	// A path outside the root, creatable by this user.
	outside := filepath.Join(root, "..", "keryx-outside")
	if err := checkThrowaway("state", outside, root); err == nil {
		t.Fatalf("checkThrowaway(%q) = nil, want a refusal", outside)
	}

	t.Run("state dir is the temp root", func(t *testing.T) {
		if _, err := drillRoot(os.TempDir()); err == nil {
			t.Fatalf("drillRoot(%q) = nil, want a refusal: /tmp is shared by every drill", os.TempDir())
		}
	})

	t.Run("state dir sits directly in the temp root", func(t *testing.T) {
		if _, err := drillRoot(filepath.Join(os.TempDir(), "keryx-state")); err == nil {
			t.Fatalf("drillRoot() = nil, want a refusal: the root would be /tmp itself")
		}
	})

	t.Run("state dir under HOME", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		if _, err := drillRoot(filepath.Join(home, "run", "state")); err == nil {
			t.Fatalf("drillRoot() = nil, want a refusal: a drill writes into a directory it made")
		}
	})

	t.Run("authority is a link out of the root", func(t *testing.T) {
		home, _ := drillHome(t, "old-access", "old-refresh")
		realAuth := filepath.Join(t.TempDir(), "auth.json")
		if err := os.WriteFile(realAuth, []byte(`{"providers":{"nous":{"access_token":"live","refresh_token":"live"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		auth := authPath(home)
		if err := os.Remove(auth); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realAuth, auth); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}

		code, _, errOut := runDrillOut(t, "boot")
		if code != 4 {
			t.Fatalf("exit = %d, want 4: a linked authority is not the sandbox's", code)
		}
		if !strings.Contains(errOut, "outside the drill root") {
			t.Fatalf("the refusal did not name the escape: %q", errOut)
		}
	})

	t.Run("state dir is a link out of the root", func(t *testing.T) {
		sandbox, elsewhere := t.TempDir(), t.TempDir()
		link := filepath.Join(sandbox, "state")
		if err := os.Symlink(elsewhere, link); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
		if _, err := drillRoot(link); err == nil {
			t.Fatalf("drillRoot(%q) = nil, want a refusal: it resolves to %q", link, elsewhere)
		}
	})

	t.Run("state dir is a link inside the root", func(t *testing.T) {
		sandbox := t.TempDir()
		real := filepath.Join(sandbox, "real-state")
		if err := os.MkdirAll(real, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(sandbox, "state")
		if err := os.Symlink(real, link); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
		if _, err := drillRoot(link); err != nil {
			t.Fatalf("drillRoot(%q) = %v, want the sandbox", link, err)
		}
	})

	t.Run("TMPDIR=/ does not widen the root", func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "state")
		t.Setenv("TMPDIR", "/")
		got, err := drillRoot(state)
		if err != nil {
			t.Fatalf("drillRoot(%q) with TMPDIR=/ = %v, want the sandbox", state, err)
		}
		if got == "/" {
			t.Fatalf("drillRoot(%q) = %q: TMPDIR must not choose the root", state, got)
		}
	})
}
