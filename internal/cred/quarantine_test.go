package cred

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// terminalPortal refuses old-refresh terminally and answers a healthy grant for
// anything else, so one stub can drive both the refusal and the recovery.
func terminalPortal(t *testing.T) *portalStub {
	t.Helper()
	return newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-nous-refresh-token") == "old-refresh" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_grant"}`)
			return
		}
		fmt.Fprint(w, tokenAnswer("fresh-access", "fresh-refresh", 3600))
	})
}

func TestTerminalRefusalQuarantinesAndStopsFurtherPosts(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := terminalPortal(t)

	r := testRefresher(auth, state, portal.srv.URL)
	_, _, err := r.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")})
	if !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want ErrTerminal", err)
	}
	if fp, ok := RejectedFingerprint(err); !ok || fp != Fingerprint("old-refresh") {
		t.Fatalf("RejectedFingerprint = %q, %v; want the judged grant", fp, ok)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
	}

	q, ok, err := ReadQuarantine(state)
	if err != nil || !ok {
		t.Fatalf("quarantine ok=%v err=%v, want a record", ok, err)
	}
	if q.RefreshFingerprint != Fingerprint("old-refresh") || !q.EpochSet || q.Epoch != 3 {
		t.Fatalf("quarantine = %+v, want old-refresh at epoch 3", q)
	}
	if q.Reason != "terminal_refusal" || q.QuarantinedAt == "" {
		t.Fatalf("quarantine reason/time = %q / %q", q.Reason, q.QuarantinedAt)
	}

	// A new Refresher is the restart case: the record is durable, and the next
	// 401 must not POST the rejected grant again.
	restarted := testRefresher(auth, state, portal.srv.URL)
	for i := 0; i < 2; i++ {
		_, _, err = restarted.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")})
		if !errors.Is(err, ErrTerminal) {
			t.Fatalf("refresh %d err = %v, want ErrTerminal", i, err)
		}
		if fp, ok := RejectedFingerprint(err); !ok || fp != Fingerprint("old-refresh") {
			t.Fatalf("quarantine refusal %d carries fingerprint %q, %v; want the refused grant", i, fp, ok)
		}
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs after two more 401s = %d, want 1", portal.posts.Load())
	}
}

func TestQuarantineStaysForARestoredOlderAuthority(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := terminalPortal(t)

	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want ErrTerminal", err)
	}

	// A backup restore puts the same chain back at a lower epoch. The
	// fingerprint still matches the quarantine, so it must stay refused.
	writeAuth(t, dir, "older-access", "old-refresh", testNow().Add(time.Hour), 1)
	restored := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := restored.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("restored authority err = %v, want ErrTerminal", err)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1 (the restore re-armed nothing)", portal.posts.Load())
	}
}

func TestStaleQuarantineForAnotherChainIsIgnored(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := terminalPortal(t)

	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want ErrTerminal", err)
	}

	// A replacement grant appears without going through StoreLogin here (the
	// peer/restore case): the old record names another chain and is ignored.
	writeAuth(t, dir, "new-access", "new-refresh", testNow().Add(time.Hour), 1)
	next := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := next.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil || outcome != OutcomeRefreshed {
		t.Fatalf("outcome=%q err=%v, want one refresh of the new chain", outcome, err)
	}
	if got.AccessToken != "fresh-access" || got.RefreshToken != "fresh-refresh" {
		t.Fatalf("credential = %+v", got)
	}
	if portal.posts.Load() != 2 {
		t.Fatalf("POSTs = %d, want 2 (refused old chain + refreshed new one)", portal.posts.Load())
	}
}

func TestLoginClearsQuarantine(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := terminalPortal(t)

	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want ErrTerminal", err)
	}
	if _, ok, err := ReadQuarantine(state); err != nil || !ok {
		t.Fatalf("quarantine before login: ok=%v err=%v", ok, err)
	}

	stored, err := StoreLogin(auth, state, Credential{
		AccessToken:  "fresh-access",
		RefreshToken: "fresh-refresh",
		ExpiresAt:    testNow().Add(time.Hour),
	}, 0, testNow())
	if err != nil {
		t.Fatalf("StoreLogin: %v", err)
	}
	if _, ok, err := ReadQuarantine(state); err != nil || ok {
		t.Fatalf("quarantine after login: ok=%v err=%v, want cleared", ok, err)
	}
	if err := CheckQuarantine(stored, state); err != nil {
		t.Fatalf("CheckQuarantine after login = %v", err)
	}

	// The new grant may refresh normally.
	next := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := next.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil || outcome != OutcomeRefreshed {
		t.Fatalf("refresh after login: outcome=%q err=%v", outcome, err)
	}
	if got.AccessToken != "fresh-access" {
		t.Fatalf("access token = %q, want the portal answer", got.AccessToken)
	}
	if portal.posts.Load() != 2 {
		t.Fatalf("POSTs = %d, want 2 (refused old chain + refreshed new one)", portal.posts.Load())
	}
}

func TestUnreadableQuarantineRefusesRefreshAndReplay(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(QuarantinePath(state), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed despite an unreadable quarantine")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrQuarantineUnreadable) {
		t.Fatalf("Refresh err = %v, want ErrQuarantineUnreadable", err)
	}
	if _, err := r.Replay(); !errors.Is(err, ErrQuarantineUnreadable) {
		t.Fatalf("Replay err = %v, want ErrQuarantineUnreadable", err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

func TestFailedQuarantineWriteKeepsTheJournal(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	// The refusal starts with no quarantine to read, then a non-empty directory
	// appears at the quarantine path during the POST, so recording the terminal
	// refusal fails deterministically.
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		if err := os.MkdirAll(filepath.Join(QuarantinePath(state), "block"), 0o700); err != nil {
			t.Errorf("block quarantine path: %v", err)
		}
		if err := os.WriteFile(filepath.Join(QuarantinePath(state), "block", "x"), []byte("x"), 0o600); err != nil {
			t.Errorf("write blocker: %v", err)
		}
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	})
	r := testRefresher(auth, state, portal.srv.URL)

	_, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
	if !errors.Is(err, ErrTerminal) {
		t.Fatalf("first err = %v, want ErrTerminal joined with the write failure", err)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
	}
	// The answered journal is the only durable record of the terminal refusal
	// while the quarantine cannot be written; it must not be unlinked.
	if j, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || !ok || j.Status != http.StatusBadRequest {
		t.Fatalf("journal = %+v ok=%v err=%v; want the answered terminal journal kept", j, ok, jerr)
	}

	// While the path is unreadable, a retry refuses before touching the journal
	// or POSTing; the journal stays.
	second := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := second.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")}); !errors.Is(err, ErrQuarantineUnreadable) {
		t.Fatalf("second err = %v, want ErrQuarantineUnreadable", err)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs after replay attempt = %d, want 1", portal.posts.Load())
	}
	if _, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || !ok {
		t.Fatalf("journal after failed record: ok=%v err=%v, want it kept", ok, jerr)
	}

	// Once the path is writable again, replay records the quarantine, unlinks
	// the journal, and later refreshes are refused without a POST.
	if err := os.RemoveAll(QuarantinePath(state)); err != nil {
		t.Fatal(err)
	}
	third := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := third.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("third err = %v, want ErrTerminal", err)
	}
	if _, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || ok {
		t.Fatalf("journal after successful record: ok=%v err=%v, want it unlinked", ok, jerr)
	}
	if _, ok, qerr := ReadQuarantine(state); qerr != nil || !ok {
		t.Fatalf("quarantine ok=%v err=%v, want recorded", ok, qerr)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs after recovery = %d, want 1", portal.posts.Load())
	}
}

func TestFailedQuarantineWriteOnReplayKeepsTheJournal(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteJournal(JournalPath(state), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusBadRequest,
		Body:               `{"error":"invalid_grant"}`,
	}); err != nil {
		t.Fatal(err)
	}
	// Make the state directory read-only so the quarantine read passes (absent)
	// but recording the terminal refusal cannot create its temp file.
	if err := os.Chmod(state, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(state, 0o700) })
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed while replaying a terminal journal")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want ErrTerminal joined with the write failure", err)
	}
	if _, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || !ok {
		t.Fatalf("journal after failed replay record: ok=%v err=%v, want it kept", ok, jerr)
	}
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("second err = %v, want the journaled terminal refusal", err)
	}
	if _, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || ok {
		t.Fatalf("journal after successful record: ok=%v err=%v, want it unlinked", ok, jerr)
	}
	if _, ok, qerr := ReadQuarantine(state); qerr != nil || !ok {
		t.Fatalf("quarantine ok=%v err=%v, want recorded after replay", ok, qerr)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestResolveTerminalJournalKeepsJournalWhenQuarantineWriteFails pins the
// ordering inside the resolver directly: the quarantine record must succeed
// before the answered terminal journal is unlinked.
func TestResolveTerminalJournalKeepsJournalWhenQuarantineWriteFails(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(filepath.Join(QuarantinePath(state), "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(QuarantinePath(state), "block", "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteJournal(JournalPath(state), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusBadRequest,
		Body:               `{"error":"invalid_grant"}`,
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	_, _, handled, err := r.resolveJournalLocked(disk, false)
	if handled || !errors.Is(err, ErrTerminal) {
		t.Fatalf("handled=%v err=%v, want a terminal refusal error", handled, err)
	}
	if _, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || !ok {
		t.Fatalf("journal after failed quarantine write: ok=%v err=%v, want it kept", ok, jerr)
	}
}

func TestLoginReportsUnremovableQuarantine(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(filepath.Join(QuarantinePath(state), "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(QuarantinePath(state), "block", "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	stored, err := StoreLogin(auth, state, Credential{
		AccessToken:  "fresh-access",
		RefreshToken: "fresh-refresh",
		ExpiresAt:    testNow().Add(time.Hour),
	}, 0, testNow())
	if !errors.Is(err, ErrStoredQuarantined) {
		t.Fatalf("err = %v, want ErrStoredQuarantined", err)
	}
	if stored.RefreshToken != "fresh-refresh" {
		t.Fatalf("stored = %+v, want the new grant reported as stored", stored)
	}
	disk, rerr := Read(auth)
	if rerr != nil || disk.RefreshToken != "fresh-refresh" {
		t.Fatalf("authority = %+v, %v; want the new grant written", disk, rerr)
	}
}

func TestTerminalJournalReplayRecordsQuarantine(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusBadRequest,
		Body:               `{"error":"invalid_grant"}`,
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed while replaying a terminal journal")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, err := r.Replay(); !errors.Is(err, ErrTerminal) {
		t.Fatalf("Replay err = %v, want the journaled terminal refusal", err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it removed", ok, err)
	}
	if _, ok, err := ReadQuarantine(state); err != nil || !ok {
		t.Fatalf("quarantine ok=%v err=%v, want the replayed terminal refusal recorded", ok, err)
	}
	if _, _, err := r.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("refresh after Replay err = %v, want the quarantine refusal", err)
	}
	if _, err := r.Replay(); !errors.Is(err, ErrTerminal) {
		t.Fatalf("second Replay err = %v, want the quarantine refusal", err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

func TestMalformedQuarantineIsUnreadable(t *testing.T) {
	cases := map[string]string{
		"not json":         "not json",
		"empty object":     "{}",
		"empty":            "",
		"empty fp":         `{"refresh_fingerprint":""}`,
		"garbage":          `{"refresh_fingerprint":"garbage"}`,
		"uppercase hex":    `{"refresh_fingerprint":"sha256:0123456789ABCDEF"}`,
		"short hex":        `{"refresh_fingerprint":"sha256:0123456789abcde"}`,
		"missing prefix":   `{"refresh_fingerprint":"0123456789abcdef"}`,
		"extra characters": `{"refresh_fingerprint":"sha256:0123456789abcdef0"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			if err := os.MkdirAll(state, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(QuarantinePath(state), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := ReadQuarantine(state); ok || !errors.Is(err, ErrQuarantineUnreadable) {
				t.Fatalf("ReadQuarantine ok=%v err=%v, want ErrQuarantineUnreadable", ok, err)
			}
			c := Credential{AccessToken: "tok", RefreshToken: "rt", ExpiresAt: testNow().Add(time.Hour)}
			if err := CheckQuarantine(c, state); !errors.Is(err, ErrQuarantineUnreadable) {
				t.Fatalf("CheckQuarantine err = %v, want ErrQuarantineUnreadable", err)
			}
		})
	}
}

func TestLoginClearsUnreadableQuarantine(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(QuarantinePath(state), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	stored, err := StoreLogin(auth, state, Credential{
		AccessToken:  "fresh-access",
		RefreshToken: "fresh-refresh",
		ExpiresAt:    testNow().Add(time.Hour),
	}, 0, testNow())
	if err != nil {
		t.Fatalf("StoreLogin over unreadable quarantine: %v", err)
	}
	if _, ok, err := ReadQuarantine(state); err != nil || ok {
		t.Fatalf("quarantine after login: ok=%v err=%v, want cleared", ok, err)
	}
	if err := CheckQuarantine(stored, state); err != nil {
		t.Fatalf("CheckQuarantine after login = %v", err)
	}
}
