package cred

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// assertWrittenFields checks what Hermes's own refresh writes beside expires_at,
// read from the file because Parse deliberately does not return them.
func assertWrittenFields(t *testing.T, path string, obtained time.Time, ttl int64) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Providers struct {
			Nous struct {
				ObtainedAt string `json:"obtained_at"`
				ExpiresIn  int64  `json:"expires_in"`
			} `json:"nous"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Providers.Nous.ObtainedAt != obtained.Format(time.RFC3339) {
		t.Fatalf("obtained_at = %q, want %s", doc.Providers.Nous.ObtainedAt, obtained.Format(time.RFC3339))
	}
	if doc.Providers.Nous.ExpiresIn != ttl {
		t.Fatalf("expires_in = %d, want %d", doc.Providers.Nous.ExpiresIn, ttl)
	}
}

func testNow() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) }

// testChainID is the chain marker writeAuth gives the authority for a given
// refresh token, so a fixture rewrite with the same token stays one chain and a
// fixture with a different token models a different login.
func testChainID(refresh string) string {
	return "test-" + Fingerprint(refresh)
}

// writeAuth writes an authority with the fields this file cares about and keeps
// the sibling provider and the derived pool row, so a test that clobbers either
// fails here rather than in a later issue.
func writeAuth(t *testing.T, dir, access, refresh string, expires time.Time, epoch int64) string {
	t.Helper()
	body := fmt.Sprintf(`{
  "version": 3,
  "active_provider": "nous",
  "providers": {
    "nous": {
      "access_token": %q,
      "refresh_token": %q,
      "token_type": "Bearer",
      "scope": "inference:invoke",
      "expires_at": %q,
      "credential_epoch": %d,
      "credential_chain": %q
    },
    "other": {"access_token": "must-survive"}
  },
  "credential_pool": {"nous": [{"access_token": "derived"}]}
}`, access, refresh, expires.UTC().Format(time.RFC3339), epoch, testChainID(refresh))
	p := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeAuthNoEpoch is writeAuth without credential_epoch: a fresh Hermes login
// rebuilds providers.nous from a whitelist and drops the key.
func writeAuthNoEpoch(t *testing.T, dir, access, refresh string, expires time.Time) error {
	t.Helper()
	body := fmt.Sprintf(`{
  "version": 3,
  "providers": {"nous": {
    "access_token": %q,
    "refresh_token": %q,
    "token_type": "Bearer",
    "expires_at": %q
  }}
}`, access, refresh, expires.UTC().Format(time.RFC3339))
	return os.WriteFile(filepath.Join(dir, "auth.json"), []byte(body), 0o600)
}

func testRefresher(authPath, stateDir, portal string) *Refresher {
	return &Refresher{
		AuthPath:  authPath,
		StateDir:  stateDir,
		PortalURL: portal,
		Now:       testNow,
		LockWait:  2 * time.Second,
		Timeout:   5 * time.Second,
	}
}

type portalStub struct {
	posts atomic.Int32
	srv   *httptest.Server
}

func newPortal(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) *portalStub {
	t.Helper()
	p := &portalStub{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.posts.Add(1)
		handler(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func tokenAnswer(access, refresh string, ttl int) string {
	return fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","scope":"inference:invoke","expires_in":%d}`,
		access, refresh, ttl)
}

func TestFifty401sOnePost(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(40 * time.Millisecond) // longer than every caller's lock wait
		fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3600))
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	// Shorter than the POST: without the process mutex, the callers would
	// contend on flock and exit 5 instead of waiting for one refresh.
	r.LockWait = 20 * time.Millisecond

	var wg sync.WaitGroup
	results := make([]Credential, 50)
	outcomes := make([]Outcome, 50)
	errs := make([]error, 50)
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], outcomes[i], errs[i] = r.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")})
		}()
	}
	wg.Wait()

	if got := portal.posts.Load(); got != 1 {
		t.Fatalf("POSTs = %d, want 1: fifty 401s redeemed a single-use token %d times", got, got)
	}
	refreshed := 0
	for i := range 50 {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if results[i].AccessToken != "new-access" {
			t.Fatalf("caller %d saw %q, want the rotated token", i, results[i].AccessToken)
		}
		if outcomes[i] == OutcomeRefreshed {
			refreshed++
		}
	}
	if refreshed != 1 {
		t.Fatalf("%d callers reported that they refreshed, want exactly 1", refreshed)
	}
}

func TestAdoptPeerRotation(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a refresh was POSTed for a credential a peer had already rotated")
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)

	// Hold the lock the way a peer would: long enough for Refresh to block, then
	// write the rotation a peer's POST would have produced, then let go.
	peerHolds := make(chan struct{})
	peerDone := make(chan struct{})
	go func() {
		_ = WithAuthLock(auth, 2*time.Second, func() error {
			close(peerHolds)
			time.Sleep(60 * time.Millisecond)
			if err := Write(auth, Credential{
				AccessToken:  "peer-access",
				RefreshToken: "peer-refresh",
				TokenType:    "Bearer",
				Scope:        "inference:invoke",
				ExpiresAt:    testNow().Add(time.Hour),
				Epoch:        4,
			}); err != nil {
				t.Error(err)
			}
			return nil
		})
		close(peerDone)
	}()

	<-peerHolds
	got, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	<-peerDone
	if err != nil {
		t.Fatal(err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
	if outcome != OutcomeAdopted {
		t.Fatalf("outcome = %q, want %q", outcome, OutcomeAdopted)
	}
	if got.AccessToken != "peer-access" || got.Epoch != 4 {
		t.Fatalf("adopted %q epoch %d, want the peer's credential", got.AccessToken, got.Epoch)
	}
}

func TestTimeoutLeavesUnknownAndNeverReposts(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	})
	r := testRefresher(auth, state, portal.srv.URL)
	r.Timeout = 50 * time.Millisecond

	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("err = %v, want ErrUnknownOutcome", err)
	}
	j, ok, err := ReadJournal(filepath.Join(state, "refresh-inflight.json"))
	if err != nil || !ok {
		t.Fatalf("journal ok=%v err=%v, want the sent phase kept", ok, err)
	}
	if j.Phase != PhaseSent {
		t.Fatalf("phase = %q, want sent", j.Phase)
	}

	before, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if before.AccessToken != "old-access" {
		t.Fatalf("access token = %q, want the old one untouched", before.AccessToken)
	}

	// The retry that a naive caller would make must not reach the portal. It
	// must still be able to serve the on-disk credential, which is unexpired.
	served, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	if !errors.Is(err, ErrJournalPending) {
		t.Fatalf("second refresh err = %v, want ErrJournalPending", err)
	}
	if served.AccessToken != "old-access" {
		t.Fatalf("served %q, want the unexpired disk token alongside the error", served.AccessToken)
	}
	if got := portal.posts.Load(); got != 1 {
		t.Fatalf("POSTs = %d, want 1: an unknown outcome was re-posted", got)
	}
}

func TestAnsweredAppliedOnce(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	r := testRefresher(auth, state, "http://127.0.0.1:1")

	answered := Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusOK,
		Body:               tokenAnswer("new-access", "new-refresh", 3600),
	}
	path := filepath.Join(state, "refresh-inflight.json")
	if err := WriteJournal(path, answered); err != nil {
		t.Fatal(err)
	}

	outcome, err := r.Replay()
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed {
		t.Fatalf("outcome = %q, want refreshed", outcome)
	}
	got, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != "new-access" || got.Epoch != 4 || !got.EpochSet {
		t.Fatalf("applied %+v, want the answer at epoch 4", got)
	}
	assertWrittenFields(t, auth, testNow().Add(-time.Minute), 3600)
	assertHighWater(t, state, 4)

	// Later, the daemon refreshes again. A journal left by the earlier crash must
	// not replay its older answer over the newer credential.
	if err := Write(auth, Credential{
		AccessToken:  "later-access",
		RefreshToken: "later-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    testNow().Add(2 * time.Hour),
		Epoch:        5,
	}); err != nil {
		t.Fatal(err)
	}
	answered.Epoch = 3
	if err := WriteJournal(path, answered); err != nil {
		t.Fatal(err)
	}
	outcome, err = r.Replay()
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeNone {
		t.Fatalf("second replay outcome = %q, want none: the journal is for a credential that is gone", outcome)
	}
	again, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if again.Epoch != 5 || again.AccessToken != "later-access" {
		t.Fatalf("disk = epoch %d %q, want the newer credential: the stale 200 was applied over it", again.Epoch, again.AccessToken)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it removed", ok, err)
	}
}

// TestCrashAfterApplyIsAlreadyApplied is the other half of the crash window: the
// authority was written, only the unlink was lost. The refreshed credential has
// a new access token but, when the portal does not rotate, the same refresh
// token, so the journal still matches the file it describes.
func TestCrashAfterApplyIsAlreadyApplied(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	r := testRefresher(auth, state, "http://127.0.0.1:1")

	if err := Write(auth, Credential{
		AccessToken:  "applied-access",
		RefreshToken: "old-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    testNow().Add(time.Hour),
		Epoch:        4,
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "refresh-inflight.json")
	if err := WriteJournal(path, Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusOK,
		Body:               `{"access_token":"applied-access","expires_in":3600}`,
		ChainID:            testChainID("old-refresh"),
	}); err != nil {
		t.Fatal(err)
	}

	outcome, err := r.Replay()
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeAlreadyApplied {
		t.Fatalf("outcome = %q, want already_applied", outcome)
	}
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.Epoch != 4 || disk.AccessToken != "applied-access" {
		t.Fatalf("disk = epoch %d %q, want the already-applied credential", disk.Epoch, disk.AccessToken)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it removed", ok, err)
	}
}

// TestStaleSentJournalDoesNotLatch is the escape hatch Capy found missing: one
// unanswered POST must not make refresh impossible forever. A human re-signs-in,
// the refresh token on disk changes, and the journal no longer describes the
// credential that matters.
func TestStaleSentJournalDoesNotLatch(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	path := filepath.Join(state, "refresh-inflight.json")
	if err := WriteJournal(path, Journal{
		Phase:              PhaseSent,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Hour),
		RefreshFingerprint: Fingerprint("old-refresh"),
	}); err != nil {
		t.Fatal(err)
	}
	// The human signs in again: a new refresh token, and per the plan a fresh
	// login drops the epoch Keryx had stamped.
	if err := writeAuthNoEpoch(t, dir, "fresh-access", "fresh-refresh", testNow().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	var saw string
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		saw = r.Header.Get("x-nous-refresh-token")
		fmt.Fprint(w, tokenAnswer("after-access", "after-refresh", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed || got.AccessToken != "after-access" {
		t.Fatalf("outcome=%q cred=%q, want a refresh", outcome, got.AccessToken)
	}
	if saw != "fresh-refresh" {
		t.Fatalf("POSTed refresh token %q, want the re-login's token", saw)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want the stale file removed", ok, err)
	}
}

// TestAnsweredRejectionIsClearedNotLatched covers the same latch on the other
// phase: an answered 401 must classify once and then stop existing, so a
// sign-in that follows is not blocked by an old rejection.
func TestAnsweredRejectionIsClearedNotLatched(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	path := filepath.Join(state, "refresh-inflight.json")
	if err := WriteJournal(path, Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusUnauthorized,
		Body:               `{"error":"invalid_grant"}`,
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a stored rejection was re-POSTed")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want the journaled terminal rejection", err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it removed", ok, err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestAnsweredSuccessResolvesWithoutASecondPost: a crash between the answer and
// the apply is completed by the journal, not by redeeming again.
func TestAnsweredSuccessResolvesWithoutASecondPost(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := WriteJournal(filepath.Join(state, "refresh-inflight.json"), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusOK,
		Body:               tokenAnswer("new-access", "new-refresh", 3600),
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("the answered journal was re-POSTed")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed || got.AccessToken != "new-access" || got.RefreshToken != "new-refresh" {
		t.Fatalf("outcome=%q cred=%+v, want the journaled answer applied", outcome, got)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
	assertWrittenFields(t, auth, testNow().Add(-time.Minute), 3600)
}

// TestTickerDoesNotRotateAnEarlyCredential is the plan's 10 minute gate: a
// scheduled tick is not a reason to spend a rotation, while --force is.
func TestTickerDoesNotRotateAnEarlyCredential(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3600))
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)

	got, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeNone || got.AccessToken != "old-access" {
		t.Fatalf("outcome=%q cred=%q, want the untouched credential", outcome, got.AccessToken)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0 before the 10 minute window", portal.posts.Load())
	}

	// Just outside the window: still nothing.
	writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(10*time.Minute+time.Second), 3)
	if _, outcome, err = r.Refresh(context.Background(), WhyTicker, TokenHandle{}); err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeNone || portal.posts.Load() != 0 {
		t.Fatalf("outcome=%q POSTs=%d, want no rotation at 10m1s", outcome, portal.posts.Load())
	}

	// Inside the window it must rotate.
	writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(9*time.Minute), 3)
	if _, outcome, err = r.Refresh(context.Background(), WhyTicker, TokenHandle{}); err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed || portal.posts.Load() != 1 {
		t.Fatalf("outcome=%q POSTs=%d, want a refresh inside the window", outcome, portal.posts.Load())
	}
}

// TestForceRotatesEvenWhenFresh keeps the cutover drill possible after the
// ticker gate was added.
func TestForceRotatesEvenWhenFresh(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3600))
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	_, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed || portal.posts.Load() != 1 {
		t.Fatalf("outcome=%q POSTs=%d, want one forced rotation", outcome, portal.posts.Load())
	}
}

// TestRestoredAuthorityIsRefused: auth.json.bak holds a spent refresh token, and
// restoring it must not look like an ordinary older file.
func TestRestoredAuthorityIsRefused(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "restored-access", "spent-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// This process already applied epoch 5; the file says 3.
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"),
		[]byte(`{"epoch":5}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed from a restored, spent authority")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed", err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestReplayHoldsTheLock: applying and unlinking is a read-modify-write against
// the same file a live Hermes mutates, so it must not run without the lock.
func TestReplayHoldsTheLock(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := WriteJournal(filepath.Join(state, "refresh-inflight.json"), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusOK,
		Body:               tokenAnswer("new-access", "new-refresh", 3600),
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	r.LockWait = 50 * time.Millisecond

	held, err := acquireLock(AuthLockPath(auth), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()

	if _, err := r.Replay(); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked", err)
	}
	if _, ok, _ := ReadJournal(filepath.Join(state, "refresh-inflight.json")); !ok {
		t.Fatal("a replay without the lock consumed the journal")
	}
}

func TestSentJournalIsUnknownAtReplay(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	if err := WriteJournal(filepath.Join(state, "refresh-inflight.json"), Journal{
		Phase:              PhaseSent,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Replay(); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("err = %v, want ErrUnknownOutcome: a sent journal is not a lost refresh", err)
	}
}

func TestRefreshSendsTheTokenInTheHeader(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	var sawHeader, sawGrant, sawClient, sawTokenInBody string
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/oauth/token" {
			t.Errorf("%s %s, want POST /api/oauth/token", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		sawTokenInBody = string(raw)
		form, _ := url.ParseQuery(string(raw))
		sawHeader = r.Header.Get("x-nous-refresh-token")
		sawGrant = form.Get("grant_type")
		sawClient = form.Get("client_id")
		fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3600))
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); err != nil {
		t.Fatal(err)
	}
	if sawHeader != "old-refresh" {
		t.Fatalf("x-nous-refresh-token = %q, want the refresh token in the header", sawHeader)
	}
	if sawGrant != "refresh_token" || sawClient != "hermes-cli" {
		t.Fatalf("form grant_type=%q client_id=%q", sawGrant, sawClient)
	}
	if sawTokenInBody == "" || strings.Contains(sawTokenInBody, "old-refresh") {
		t.Fatalf("form body %q carries the refresh token; Hermes sends it in the header only", sawTokenInBody)
	}
}

func TestSuccessWritesTheAuthorityAndClearsTheJournal(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3598))
	})
	r := testRefresher(auth, state, portal.srv.URL)

	got, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed || got.AccessToken != "new-access" || got.Epoch != 4 {
		t.Fatalf("outcome=%q cred=%+v", outcome, got)
	}
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.RefreshToken != "new-refresh" || !disk.ExpiresAt.Equal(testNow().Add(3598*time.Second)) {
		t.Fatalf("disk = %+v, want the rotated credential with its expiry", disk)
	}
	assertWrittenFields(t, auth, testNow(), 3598)
	assertHighWater(t, state, 4)
	if _, ok, err := ReadJournal(filepath.Join(state, "refresh-inflight.json")); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want removed after a successful apply", ok, err)
	}
	// The sibling provider and the derived row are not ours to touch.
	raw, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Providers map[string]json.RawMessage `json:"providers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var other struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(doc.Providers["other"], &other)
	if other.AccessToken != "must-survive" {
		t.Fatalf("sibling provider = %+v, want it untouched", other)
	}
}

func TestAnswerWithoutRefreshTokenKeepsTheOldOne(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"access_token":"new-access","expires_in":60}`)
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	got, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil {
		t.Fatal(err)
	}
	if got.RefreshToken != "old-refresh" {
		t.Fatalf("refresh token = %q, want the unrotated one kept", got.RefreshToken)
	}
	if got.TokenType != "Bearer" || got.Scope != "inference:invoke" {
		t.Fatalf("token type/scope = %q/%q, want the previous values kept", got.TokenType, got.Scope)
	}
}

func TestFailureClassification(t *testing.T) {
	for name, tc := range map[string]struct {
		status      int
		header      map[string]string
		body        string
		want        error
		possibly    bool
		keepJournal bool
	}{
		"server error":                 {500, nil, `{}`, ErrRetryable, true, true},
		"server error, challenge body": {500, nil, `{"error":"challenge_required"}`, ErrRetryable, true, true},
		"edge challenge":               {403, map[string]string{"x-vercel-mitigated": "deny"}, ``, ErrRetryable, false, false},
		"edge challenge on 429":        {429, map[string]string{"x-vercel-mitigated": "challenge"}, ``, ErrRetryable, false, false},
		"edge challenge on 428":        {428, map[string]string{"x-vercel-mitigated": "challenge"}, ``, ErrRetryable, false, false},
		"invalid_grant":                {400, nil, `{"error":"invalid_grant","error_description":"expired"}`, ErrTerminal, false, false},
		"reused":                       {400, nil, `{"error":"refresh_token_reused"}`, ErrTerminal, false, false},
		"unauthorized no code":         {401, nil, ``, ErrTerminal, false, false},
		"reuse in description":         {400, nil, `{"error":"invalid_request","error_description":"Refresh token reuse detected"}`, ErrTerminal, false, false},
		"gateway body, no error":       {404, nil, `<html>not found</html>`, ErrRetryable, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
			before, err := os.ReadFile(auth)
			if err != nil {
				t.Fatal(err)
			}
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
			_, _, err = r.Refresh(context.Background(), WhyForce, TokenHandle{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if got := errors.Is(err, ErrPossiblySpent); got != tc.possibly {
				t.Fatalf("err = %v, possiblySpent=%v want %v", err, got, tc.possibly)
			}
			after, err := os.ReadFile(auth)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatal("a failed refresh changed the authority")
			}
			jpath := filepath.Join(dir, "state", "refresh-inflight.json")
			j, ok, jerr := ReadJournal(jpath)
			if tc.keepJournal {
				// A possibly-spent answer is durable uncertainty: the answered
				// journal stays for the next Refresh/Replay to refuse without
				// another POST, and it is not a terminal quarantine.
				if jerr != nil || !ok || j.Phase != PhaseAnswered || j.Status != tc.status || j.RefreshFingerprint != Fingerprint("old-refresh") {
					t.Fatalf("journal = %+v ok=%v err=%v; want the answered %d kept", j, ok, jerr, tc.status)
				}
				if _, qok, qerr := ReadQuarantine(filepath.Join(dir, "state")); qerr != nil || qok {
					t.Fatalf("quarantine ok=%v err=%v; a possibly-spent answer is not terminal", qok, qerr)
				}
			} else if ok || jerr != nil {
				t.Fatalf("journal ok=%v err=%v, want it removed after classification", ok, jerr)
			}
		})
	}
}

// TestPossiblySpentJournalBlocksRefreshAndReplayUntilGrantChanges: a 5xx or
// unrecognised non-2xx answer is durable uncertainty. Its answered journal is
// kept; Refresh (force, 401 and ticker) and Replay refuse the same grant with no
// POST; a new login replaces the refresh token and makes the journal stale, so
// the new grant may refresh.
func TestPossiblySpentJournalBlocksRefreshAndReplayUntilGrantChanges(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	before, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	refuse := true
	var posted []string
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		posted = append(posted, r.Header.Get("x-nous-refresh-token"))
		refusing := refuse
		mu.Unlock()
		if refusing {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{}`)
			return
		}
		fmt.Fprint(w, tokenAnswer("fresh-access", "fresh-refresh", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrPossiblySpent) || !errors.Is(err, ErrRetryable) {
		t.Fatalf("first err = %v, want ErrRetryable wrapping ErrPossiblySpent", err)
	}
	jpath := JournalPath(state)
	assertPossiblySpentJournal := func(stage string) {
		t.Helper()
		j, ok, jerr := ReadJournal(jpath)
		if jerr != nil || !ok || j.Phase != PhaseAnswered || j.Status != http.StatusInternalServerError || j.RefreshFingerprint != Fingerprint("old-refresh") {
			t.Fatalf("%s: journal = %+v ok=%v err=%v; want answered/500 kept", stage, j, ok, jerr)
		}
	}
	assertPossiblySpentJournal("after first refusal")
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
	}
	if _, qok, qerr := ReadQuarantine(state); qerr != nil || qok {
		t.Fatalf("quarantine ok=%v err=%v; a possibly-spent answer is not terminal", qok, qerr)
	}

	// No automatic retry path may POST the same grant: force, ticker and the
	// demand-driven 401 all refuse through the kept journal, with the judged
	// grant's fingerprint for ticker suppression.
	for _, tc := range []struct {
		name   string
		why    Why
		failed TokenHandle
	}{
		{"force", WhyForce, TokenHandle{}},
		{"ticker", WhyTicker, TokenHandle{}},
		{"401", Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")}},
	} {
		_, _, err := r.Refresh(context.Background(), tc.why, tc.failed)
		if !errors.Is(err, ErrPossiblySpent) || !errors.Is(err, ErrRetryable) {
			t.Fatalf("%s err = %v, want ErrRetryable wrapping ErrPossiblySpent", tc.name, err)
		}
		if fp, ok := RejectedFingerprint(err); !ok || fp != Fingerprint("old-refresh") {
			t.Fatalf("%s RejectedFingerprint = %q, %v; want the judged grant", tc.name, fp, ok)
		}
		assertPossiblySpentJournal("after " + tc.name)
	}
	if _, err := r.Replay(); !errors.Is(err, ErrPossiblySpent) {
		t.Fatalf("Replay err = %v, want ErrPossiblySpent", err)
	}
	assertPossiblySpentJournal("after Replay")
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs after retry/replay = %d, want 1", portal.posts.Load())
	}
	after, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("a possibly-spent refusal changed the authority")
	}

	// A new login replaces the refresh token and witness; the old journal is
	// stale (different fingerprint) and is discarded on the next refresh.
	if _, err := StoreLogin(auth, state, Credential{
		AccessToken:  "login-access",
		RefreshToken: "login-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    testNow().Add(time.Hour),
	}, 0, testNow()); err != nil {
		t.Fatalf("StoreLogin: %v", err)
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	next := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := next.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil || outcome != OutcomeRefreshed || got.AccessToken != "fresh-access" {
		t.Fatalf("after new login: outcome=%q cred=%q err=%v, want one refresh of the new grant", outcome, got.AccessToken, err)
	}
	mu.Lock()
	gotPosted := append([]string(nil), posted...)
	mu.Unlock()
	if len(gotPosted) != 2 || gotPosted[0] != "old-refresh" || gotPosted[1] != "login-refresh" {
		t.Fatalf("POSTed refresh tokens %q, want old-refresh then the login's token", gotPosted)
	}
	if _, ok, err := ReadJournal(jpath); ok || err != nil {
		t.Fatalf("journal after new login refresh: ok=%v err=%v, want the stale file removed", ok, err)
	}
}

// TestPossiblySpentJournalClearsAfterPeerRotation: a peer rotation changes the
// refresh token on disk (same login chain), which makes the possibly-spent
// journal stale. The next refresh discards it and redeems the peer's token.
func TestPossiblySpentJournalClearsAfterPeerRotation(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := WriteJournal(JournalPath(state), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusInternalServerError,
		Body:               `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := Write(auth, Credential{
		AccessToken:  "peer-access",
		RefreshToken: "peer-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    testNow().Add(time.Hour),
		Epoch:        4,
		ChainID:      testChainID("old-refresh"),
	}); err != nil {
		t.Fatal(err)
	}
	var saw string
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		saw = r.Header.Get("x-nous-refresh-token")
		fmt.Fprint(w, tokenAnswer("next-access", "next-refresh", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
	if err != nil || outcome != OutcomeRefreshed || got.AccessToken != "next-access" {
		t.Fatalf("outcome=%q cred=%q err=%v, want one refresh of the peer's grant", outcome, got.AccessToken, err)
	}
	if saw != "peer-refresh" {
		t.Fatalf("POSTed refresh token %q, want the peer's token", saw)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
	}
	if _, ok, err := ReadJournal(JournalPath(state)); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want the stale file removed", ok, err)
	}
}

// TestPossiblySpentJournalSupersededByLaterAuthorityEpoch: the authority's later
// epoch with the same refresh token means a newer answer was already applied
// and this answered journal is obsolete; it is discarded without a POST, the
// existing superseded rule for any answered non-200 journal.
func TestPossiblySpentJournalSupersededByLaterAuthorityEpoch(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 4)
	if err := WriteJournal(JournalPath(state), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusInternalServerError,
		Body:               `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a superseded possibly-spent journal was re-POSTed")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay outcome=%q err=%v, want none from the superseded journal", outcome, err)
	}
	if _, ok, err := ReadJournal(JournalPath(state)); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want the superseded file removed", ok, err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

func TestContentionWithAnotherProcessIsNotARetry(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed while another process held the lock")
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	r.LockWait = 50 * time.Millisecond

	held, err := acquireLock(AuthLockPath(auth), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()

	_, _, err = r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked so the command exits 5", err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

func TestRefreshRefusesAnEmptyStore(t *testing.T) {
	dir := t.TempDir()
	r := testRefresher(filepath.Join(dir, "auth.json"), filepath.Join(dir, "state"), "http://127.0.0.1:1")
	if _, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); !errors.Is(err, ErrAbsent) {
		t.Fatalf("err = %v, want ErrAbsent: no credential is not a refresh", err)
	}
}

func TestAnsweredMissingAccessTokenIsUnknown(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"token_type":"Bearer","expires_in":60}`)
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("err = %v, want ErrUnknownOutcome", err)
	}
	if disk, err := Read(auth); err != nil || disk.AccessToken != "old-access" {
		t.Fatalf("disk = %+v err=%v, want it untouched", disk, err)
	}
}

// Test401WithANewerDiskTokenDoesNotRedeem: if the failed access token is not the
// one on disk, the 401 was about a credential that is already gone. Retrying
// with the disk token is free; redeeming is the chain's last token.
func Test401WithANewerDiskTokenDoesNotRedeem(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "disk-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a 401 for a stale access token was redeemed")
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), Why401, TokenHandle{Token: "expired-access", ChainID: testChainID("old-refresh")})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeDiskToken || got.AccessToken != "disk-access" {
		t.Fatalf("outcome=%q cred=%q, want disk_token with the disk credential", outcome, got.AccessToken)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestRefusedConnectionIsRetryableAndClearsTheJournal: a dial failure proves the
// POST never left, so the sent record must not latch the next attempt.
func TestRefusedConnectionIsRetryableAndClearsTheJournal(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrRetryable) {
		t.Fatalf("err = %v, want ErrRetryable for a dial failure", err)
	}
	if _, ok, err := ReadJournal(filepath.Join(state, "refresh-inflight.json")); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want the sent record removed: nothing was sent", ok, err)
	}
	// And the next attempt is allowed to try again, which is what "retryable"
	// has to mean.
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrRetryable) {
		t.Fatalf("second err = %v, want ErrRetryable, not ErrJournalPending", err)
	}
}

// TestUnsendableRequestClearsTheJournal covers the other "certainly not sent"
// case: a URL Go refuses to build a request from.
func TestUnsendableRequestClearsTheJournal(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	r := testRefresher(auth, state, "://no-scheme")
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrRetryable) {
		t.Fatalf("err = %v, want ErrRetryable for an unbuildable request", err)
	}
	if _, ok, err := ReadJournal(filepath.Join(state, "refresh-inflight.json")); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it removed", ok, err)
	}
}

func assertHighWater(t *testing.T, state string, want int64) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(state, "credential-epoch"))
	if err != nil {
		t.Fatal(err)
	}
	var hw struct {
		Epoch int64 `json:"epoch"`
	}
	if err := json.Unmarshal(raw, &hw); err != nil {
		t.Fatal(err)
	}
	if hw.Epoch != want {
		t.Fatalf("high-water epoch = %d, want %d", hw.Epoch, want)
	}
}

// TestHighWaterNeverMovesBackwards: a late replay must not lower the witness a
// newer apply already raised, or the restore check stops working.
func TestHighWaterNeverMovesBackwards(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	witness := fmt.Sprintf(`{"epoch":9,"refresh_fingerprint":%q}`+"\n", Fingerprint("chain-a"))
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(witness), 0o600); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(filepath.Join(dir, "auth.json"), state, "http://127.0.0.1:1")
	if err := r.recordHighWater(Credential{RefreshToken: "chain-a", Epoch: 6}, true); err != nil {
		t.Fatal(err)
	}
	assertHighWater(t, state, 9)
	if err := r.recordHighWater(Credential{RefreshToken: "chain-a", Epoch: 11}, true); err != nil {
		t.Fatal(err)
	}
	assertHighWater(t, state, 11)
	// A different chain replaces the witness rather than being refused by it.
	if err := r.recordHighWater(Credential{RefreshToken: "chain-b", Epoch: 1}, true); err != nil {
		t.Fatal(err)
	}
	assertHighWater(t, state, 1)
}

// TestRestoreWithAJournalIsRefusedBeforeTheAnswer: the anti-restore check runs
// on the authority before a journaled 200 can be applied, so a restored file
// cannot be re-armed by replaying an answer that belongs to it.
func TestRestoreWithAJournalIsRefusedBeforeTheAnswer(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "restored-access", "spent-refresh", testNow().Add(time.Hour), 5)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(`{"epoch":9}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteJournal(filepath.Join(state, "refresh-inflight.json"), Journal{
		Phase:              PhaseAnswered,
		Epoch:              5,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("spent-refresh"),
		Status:             http.StatusOK,
		Body:               tokenAnswer("revived-access", "revived-refresh", 3600),
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	if _, err := r.Replay(); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed", err)
	}
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.AccessToken != "restored-access" {
		t.Fatalf("disk = %q, want the restored file untouched", disk.AccessToken)
	}
	assertHighWater(t, state, 9)
}

// TestSentJournalWithALaterEpochIsDiscarded: the same refresh token at a later
// epoch means a newer answer has already been applied without rotating the
// token, so the older sent record is obsolete and must not latch.
func TestSentJournalWithALaterEpochIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "newer-access", "old-refresh", testNow().Add(time.Hour), 5)
	path := filepath.Join(state, "refresh-inflight.json")
	if err := WriteJournal(path, Journal{
		Phase:              PhaseSent,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Hour),
		RefreshFingerprint: Fingerprint("old-refresh"),
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tokenAnswer("forced-access", "forced-refresh", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); err != nil {
		t.Fatal(err)
	} else if outcome != OutcomeRefreshed || portal.posts.Load() != 1 {
		t.Fatalf("outcome=%q POSTs=%d, want one refresh", outcome, portal.posts.Load())
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want the stale record removed", ok, err)
	}
}

// TestAnsweredRejectionPastTheAuthorityIsNotReportedAsApplied: a rejection for
// an epoch the authority has moved past is history, not an applied answer.
func TestAnsweredRejectionPastTheAuthorityIsNotReportedAsApplied(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "newer-access", "old-refresh", testNow().Add(time.Hour), 5)
	if err := WriteJournal(filepath.Join(state, "refresh-inflight.json"), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusInternalServerError,
		Body:               `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	outcome, err := r.Replay()
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeNone {
		t.Fatalf("outcome = %q, want none, not already_applied", outcome)
	}
}

// Test401WithAStaleDiskTokenRedeems: the 120 s floor means a nearly expired disk
// token is not an answer to a 401; it is time to refresh.
func Test401WithAStaleDiskTokenRedeems(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "disk-access", "old-refresh", testNow().Add(60*time.Second), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3600))
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), Why401, TokenHandle{Token: "expired-access", ChainID: testChainID("old-refresh")})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed || got.AccessToken != "new-access" {
		t.Fatalf("outcome=%q cred=%q, want a refresh", outcome, got.AccessToken)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
	}
}

// TestResetAfterThePostIsUnknown is H1: a connection reset on an established
// connection may arrive after the portal consumed the token. Calling it "never
// sent" and re-posting redeems one rotation twice.
func TestResetAfterThePostIsUnknown(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		if tcp, ok := conn.(interface{ SetLinger(int) error }); ok {
			_ = tcp.SetLinger(0)
		}
		_ = conn.Close()
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("err = %v, want ErrUnknownOutcome: a reset after the POST may have rotated", err)
	}
	j, ok, err := ReadJournal(filepath.Join(state, "refresh-inflight.json"))
	if err != nil || !ok || j.Phase != PhaseSent {
		t.Fatalf("journal ok=%v phase=%q err=%v, want the sent record kept", ok, j.Phase, err)
	}
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrJournalPending) {
		t.Fatalf("second err = %v, want ErrJournalPending", err)
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1: the reset was re-posted", portal.posts.Load())
	}
}

// TestReloginResetsTheWitness: a fresh Hermes login drops credential_epoch, so
// the witness describes a chain that no longer exists. Keeping it would refuse
// the new chain's first refresh forever with the wrong diagnosis.
func TestReloginResetsTheWitness(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	witness := fmt.Sprintf(`{"epoch":9,"refresh_fingerprint":%q}`+"\n", Fingerprint("old-refresh"))
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(witness), 0o600); err != nil {
		t.Fatal(err)
	}
	// The human signs in again: a new refresh token, no epoch key.
	if err := writeAuthNoEpoch(t, dir, "login-access", "login-refresh", testNow().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tokenAnswer("after-access", "after-refresh", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); err != nil {
		t.Fatal(err)
	} else if outcome != OutcomeRefreshed {
		t.Fatalf("outcome = %q, want the new chain's first refresh", outcome)
	}
	// The new chain starts at epoch 1, not at the old witness's 9.
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.Epoch != 1 || !disk.EpochSet {
		t.Fatalf("epoch = %d set=%v, want the new chain at 1", disk.Epoch, disk.EpochSet)
	}
	assertHighWater(t, state, 1)
	assertWitnessChain(t, state, "after-refresh")
	// And the next call is not refused.
	if _, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); err != nil {
		t.Fatalf("second refresh err = %v, want no refusal after a re-login", err)
	} else if outcome != OutcomeNone {
		t.Fatalf("outcome = %q, want none (the new token is fresh)", outcome)
	}
	// And the spent token the witness now names is refused without its epoch.
	if err := writeAuthNoEpoch(t, dir, "stale-access", "after-refresh", testNow().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	posts := portal.posts.Load()
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed", err)
	}
	if portal.posts.Load() != posts {
		t.Fatalf("POSTs = %d, want no new POST", portal.posts.Load())
	}
}

// TestRefreshChecksRestoreBeforeTheJournal: the anti-restore check must run on
// the Refresh path too, not only in Replay.
func TestRefreshChecksRestoreBeforeTheJournal(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "restored-access", "spent-refresh", testNow().Add(time.Hour), 5)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(`{"epoch":9}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteJournal(filepath.Join(state, "refresh-inflight.json"), Journal{
		Phase:              PhaseAnswered,
		Epoch:              5,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("spent-refresh"),
		Status:             http.StatusOK,
		Body:               tokenAnswer("revived-access", "revived-refresh", 3600),
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed from a restored authority")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed before the journal is applied", err)
	}
	if disk, err := Read(auth); err != nil || disk.AccessToken != "restored-access" {
		t.Fatalf("disk = %+v err=%v, want the restored file untouched", disk, err)
	}
	assertHighWater(t, state, 9)
}

// TestJournalEpochAheadOfAuthorityIsRefused covers the journal witness itself,
// with no high-water file to shadow it.
func TestJournalEpochAheadOfAuthorityIsRefused(t *testing.T) {
	for name, phase := range map[string]Phase{"sent": PhaseSent, "answered": PhaseAnswered} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
			j := Journal{
				Phase:              phase,
				Epoch:              5,
				SentAt:             testNow().Add(-time.Minute),
				RefreshFingerprint: Fingerprint("old-refresh"),
			}
			if phase == PhaseAnswered {
				j.AnsweredAt = testNow().Add(-time.Minute)
				j.Status = http.StatusOK
				j.Body = tokenAnswer("new-access", "new-refresh", 3600)
			}
			if err := WriteJournal(filepath.Join(state, "refresh-inflight.json"), j); err != nil {
				t.Fatal(err)
			}
			r := testRefresher(auth, state, "http://127.0.0.1:1")
			if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
				t.Fatalf("err = %v, want ErrEpochRegressed", err)
			}
			if disk, err := Read(auth); err != nil || disk.AccessToken != "old-access" {
				t.Fatalf("disk = %+v err=%v, want it untouched", disk, err)
			}
		})
	}
}

// TestJournalWriteFailureIsRetryable: no journal means no POST. Reporting
// "unknown" there would be as wrong as reporting it for a reset.
func TestJournalWriteFailureIsRetryable(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(state, 0o700) })
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed without a durable journal")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrRetryable) {
		t.Fatalf("err = %v, want ErrRetryable: nothing was sent", err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestAdoptAnAccessOnlyRotation: Hermes does not always rotate the refresh
// token. A changed access token is still a credential a peer just wrote, and
// redeeming over it is unnecessary even when it is close to expiry.
func TestAdoptAnAccessOnlyRotation(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed over a credential a peer had just written")
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)

	peerHolds := make(chan struct{})
	peerDone := make(chan struct{})
	go func() {
		_ = WithAuthLock(auth, 2*time.Second, func() error {
			close(peerHolds)
			time.Sleep(60 * time.Millisecond)
			if err := Write(auth, Credential{
				AccessToken:  "peer-access",
				RefreshToken: "old-refresh",
				TokenType:    "Bearer",
				Scope:        "inference:invoke",
				ExpiresAt:    testNow().Add(60 * time.Second), // inside the 120 s floor
				Epoch:        3,
			}); err != nil {
				t.Error(err)
			}
			return nil
		})
		close(peerDone)
	}()

	<-peerHolds
	got, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	<-peerDone
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeAdopted || got.AccessToken != "peer-access" {
		t.Fatalf("outcome=%q cred=%q, want the peer's access token adopted", outcome, got.AccessToken)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestProxyConnectFailureIsNotSent: a failed tunnel to the proxy proves the
// portal was never reached, so the record must not latch.
func TestProxyConnectFailureIsNotSent(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	r := testRefresher(auth, state, "http://portal.invalid")
	r.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "proxyconnect", Err: errors.New("tls: handshake failure")}
	})}
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrRetryable) {
		t.Fatalf("err = %v, want ErrRetryable", err)
	}
	if _, ok, err := ReadJournal(filepath.Join(state, "refresh-inflight.json")); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it removed", ok, err)
	}
}

// TestFirstGenerationBakKeepsTheWitness: the .bak written by the first Keryx
// write is a pre-keryx file with no epoch. Using it must fail on the portal, but
// it must not erase the witness that still protects later backups.
func TestFirstGenerationBakKeepsTheWitness(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	// The chain's current token is "current-refresh"; the .bak holds the
	// previous, spent one.
	witness := fmt.Sprintf(`{"epoch":9,"refresh_fingerprint":%q}`+"\n", Fingerprint("current-refresh"))
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(witness), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAuthNoEpoch(t, dir, "old-access", "spent-refresh", testNow().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	})
	r := testRefresher(authPathIn(dir), state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want the portal's terminal rejection", err)
	}
	assertHighWater(t, state, 9)

	// A later, post-keryx backup at epoch 5 is still refused by that witness.
	writeAuth(t, dir, "post-access", "post-refresh", testNow().Add(time.Hour), 5)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed", err)
	}
}

func authPathIn(dir string) string { return filepath.Join(dir, "auth.json") }

// TestWitnessErrorsRefuseThePost: an unreadable witness is not a missing one.
// The POST has to stop, and boot must be able to tell why (ErrWitnessUnreadable)
// so it refuses to open the port instead of treating the failure as unknown.
func TestWitnessErrorsRefuseThePost(t *testing.T) {
	for name, corrupt := range map[string]func(path string){
		"directory": func(path string) { _ = os.Mkdir(path, 0o700) },
		"not json":  func(path string) { _ = os.WriteFile(path, []byte("not json\n"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
			if err := os.MkdirAll(state, 0o700); err != nil {
				t.Fatal(err)
			}
			corrupt(filepath.Join(state, "credential-epoch"))
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("POSTed without a trustworthy witness")
			})
			r := testRefresher(auth, state, portal.srv.URL)
			if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrWitnessUnreadable) {
				t.Fatalf("err = %v, want ErrWitnessUnreadable", err)
			}
			if portal.posts.Load() != 0 {
				t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
			}
		})
	}
}

// TestTerminalRefusalDoesNotEchoThePortalBody: the portal's error_description is
// untrusted text and this error is logged by the daemon. The classification may
// name a known code (invalid_grant) and nothing else from the body.
func TestTerminalRefusalDoesNotEchoThePortalBody(t *testing.T) {
	body := []byte(`{"error":"invalid_grant","error_description":"CANARY-DO-NOT-LOG refresh token already used; see https://portal.invalid/reset?token=CANARY2"}`)
	err := terminalOrRetryable(http.StatusUnauthorized, "", body)
	if !errors.Is(err, ErrTerminal) {
		t.Fatalf("err = %v, want ErrTerminal", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "invalid_grant") {
		t.Fatalf("message %q lost the classification", msg)
	}
	for _, canary := range []string{"CANARY-DO-NOT-LOG", "CANARY2", "portal.invalid", "refresh token already used"} {
		if strings.Contains(msg, canary) {
			t.Fatalf("message %q echoes portal text %q", msg, canary)
		}
	}

	// An unrecognised code must not be echoed either, and a reuse hint in the
	// description still classifies without leaking the description.
	weird := []byte(`{"error":"CANARY-CODE","error_description":"CANARY-DESC refresh token reuse detected"}`)
	err = terminalOrRetryable(http.StatusBadRequest, "", weird)
	if !errors.Is(err, ErrTerminal) {
		t.Fatalf("masked error = %v, want ErrTerminal", err)
	}
	if strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("message %q echoes portal text", err.Error())
	}
	other := []byte(`{"error":"CANARY-CODE","error_description":"something else"}`)
	if msg := terminalOrRetryable(http.StatusBadRequest, "", other).Error(); strings.Contains(msg, "CANARY") {
		t.Fatalf("message %q echoes an unrecognised code", msg)
	}

	// The edge-challenge header is read and journaled for classification; its
	// value must not be logged either.
	edge := terminalOrRetryable(http.StatusForbidden, "CANARY-MITIGATED", nil)
	if !errors.Is(edge, ErrRetryable) {
		t.Fatalf("edge refusal = %v, want ErrRetryable", edge)
	}
	if strings.Contains(edge.Error(), "CANARY") {
		t.Fatalf("edge refusal %q echoes the mitigation header", edge.Error())
	}
	if errors.Is(edge, ErrPossiblySpent) {
		t.Fatalf("edge refusal = %v; an edge challenge happens before the grant is touched", edge)
	}
}

// TestRefusalsCarryTheRejectedFingerprint: a caller that suppresses a refused
// grant (the serve ticker) must bind the suppression to the grant cred judged
// under auth.lock, not to whatever is on disk after the lock is released.
func TestRefusalsCarryTheRejectedFingerprint(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		terminal  bool
		possibly  bool
		mitigated string
	}{
		{"terminal", http.StatusBadRequest, `{"error":"invalid_grant"}`, true, false, ""},
		{"5xx after post", http.StatusBadGateway, `{"error":"server_error"}`, false, true, ""},
		{"unrecognised code", http.StatusBadRequest, `{"error":"mystery"}`, false, true, ""},
		{"edge challenge", http.StatusTooManyRequests, ``, false, false, "challenge"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.mitigated != "" {
					w.Header().Set("x-vercel-mitigated", tc.mitigated)
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			r := testRefresher(auth, state, portal.srv.URL)
			_, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
			if err == nil {
				t.Fatal("Refresh succeeded, want a refusal")
			}
			if tc.terminal != errors.Is(err, ErrTerminal) {
				t.Fatalf("err = %v, terminal=%v want %v", err, errors.Is(err, ErrTerminal), tc.terminal)
			}
			if !tc.terminal && !errors.Is(err, ErrRetryable) {
				t.Fatalf("err = %v, want ErrRetryable classification", err)
			}
			if tc.possibly != errors.Is(err, ErrPossiblySpent) {
				t.Fatalf("err = %v, possiblySpent=%v want %v", err, errors.Is(err, ErrPossiblySpent), tc.possibly)
			}
			fp, ok := RejectedFingerprint(err)
			if tc.terminal || tc.possibly {
				if !ok || fp != Fingerprint("old-refresh") {
					t.Fatalf("RejectedFingerprint = %q, %v; want the judged grant", fp, ok)
				}
			} else if ok {
				t.Fatalf("RejectedFingerprint = %q for a pre-grant edge challenge", fp)
			}
		})
	}
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset by peer") }
func (failingBody) Close() error             { return nil }

// TestReadAnswerFailureIsUnknown: the portal answered, then the connection died
// mid-body, after the request was certainly received. That is unknown, and the
// sent record must stay.
func TestReadAnswerFailureIsUnknown(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	r := testRefresher(auth, state, "http://portal.invalid")
	r.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       failingBody{},
		}, nil
	})}
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("err = %v, want ErrUnknownOutcome", err)
	}
	j, ok, err := ReadJournal(filepath.Join(state, "refresh-inflight.json"))
	if err != nil || !ok || j.Phase != PhaseSent {
		t.Fatalf("journal ok=%v phase=%q err=%v, want the sent record kept", ok, j.Phase, err)
	}
}

// TestSameChainWithoutEpochIsRefused: a file that carries the witness's chain
// but not its epoch is exactly the pre-keryx .bak whose token was already
// spent. It must not be redeemed.
func TestSameChainWithoutEpochIsRefused(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	witness := fmt.Sprintf(`{"epoch":9,"refresh_fingerprint":%q}`+"\n", Fingerprint("current-refresh"))
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(witness), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAuthNoEpoch(t, dir, "old-access", "current-refresh", testNow().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("redeemed a file that carries the witness's chain without its epoch")
	})
	r := testRefresher(authPathIn(dir), state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed", err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

func assertWitnessChain(t *testing.T, state, token string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(state, "credential-epoch"))
	if err != nil {
		t.Fatal(err)
	}
	var hw struct {
		Fingerprint string `json:"refresh_fingerprint"`
	}
	if err := json.Unmarshal(raw, &hw); err != nil {
		t.Fatal(err)
	}
	if hw.Fingerprint != Fingerprint(token) {
		t.Fatalf("witness fingerprint = %q, want the fingerprint of %q", hw.Fingerprint, token)
	}
}

// TestEpochBoundary pins the comparison: exactly one below the witness is a
// restore, exactly equal is the state the witness describes.
func TestEpochBoundary(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 8)
	witness := fmt.Sprintf(`{"epoch":9,"refresh_fingerprint":%q,"credential_chain":%q}`+"\n", Fingerprint("old-refresh"), testChainID("old-refresh"))
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(witness), 0o600); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed from an authority one epoch below the witness")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed at epoch 8 vs 9", err)
	}

	writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 9)
	// Equal to the witness: allowed, and a fresh ticker does nothing.
	if _, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); err != nil {
		t.Fatalf("err = %v, want no refusal at epoch 9", err)
	} else if outcome != OutcomeNone {
		t.Fatalf("outcome = %q, want none", outcome)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestSharedStateDirRefusesTheSecondAuthority documents the one-authority
// assumption: the second authority's lower epoch looks exactly like a restore,
// and is refused with that message by design. A real re-login is `keryx login`,
// which replaces the witness under the lock; a refresh cannot tell a second
// authority from a restored file, so it refuses instead of spending.
func TestSharedStateDirRefusesTheSecondAuthority(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "b-access", "chain-b", testNow().Add(time.Hour), 5)
	witness := fmt.Sprintf(`{"epoch":9,"refresh_fingerprint":%q}`+"\n", Fingerprint("chain-a"))
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte(witness), 0o600); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed for a second authority sharing a state dir")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want the documented refusal", err)
	}
}

// TestTheDrillClientIgnoresAnEnvironmentProxy: http.ProxyFromEnvironment exempts
// only the literal "localhost" and loopback IPs. The drill accepts "0.0.0.0" and
// "LOCALHOST." too, and through a proxy those would send the refresh token to a
// hop nobody chose. The drill client must not consult the environment at all.
//
// The assertion is on the transport's Proxy, not on a request: ProxyFromEnvironment
// caches the environment at first use, so a second test that sets the variables
// sees whatever the first one left. The end-to-end row in scripts/login-e2e.sh is
// the behavioural proof, with a dead proxy exported around a real drill login.
func TestTheDrillClientIgnoresAnEnvironmentProxy(t *testing.T) {
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer portal.Close()

	portalTransport, ok := NewPortalClient().Transport.(*http.Transport)
	if !ok || portalTransport.Proxy == nil {
		t.Fatal("the portal client no longer consults the environment: a public proxy is a supported route")
	}
	drillTransport, ok := NewDrillClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("drill transport is %T, want *http.Transport", NewDrillClient().Transport)
	}
	if drillTransport.Proxy != nil {
		t.Fatalf("the drill client has a Proxy function: an exported HTTP_PROXY would receive the token")
	}
	// And the no-proxy path is exercised, not only declared.
	var proxied int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&proxied, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	portalURL := strings.Replace(portal.URL, "127.0.0.1", "0.0.0.0", 1)
	resp, err := NewDrillClient().Get(portalURL + "/drill/state")
	if err != nil {
		t.Fatalf("GET %s: %v", portalURL, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want the portal's 200", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&proxied); got != 0 {
		t.Fatalf("the drill client used the environment proxy %d time(s)", got)
	}
}

// TestChallenge428IsDurableAndNotRetryable: a 428 (or an explicit
// challenge_required error) is the plan's kill criterion, not a retry. The
// answered journal stays as the durable CHALLENGE state, status can read it,
// and no later refresh or replay POSTs again until a human acts.
func TestChallenge428IsDurableAndNotRetryable(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"status 428":         {http.StatusPreconditionRequired, `{"error":"challenge_required","error_description":"complete the challenge"}`},
		"status 428 no body": {http.StatusPreconditionRequired, ``},
		"challenge_required": {http.StatusBadRequest, `{"error":"challenge_required","error_description":"complete the challenge"}`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			r := testRefresher(auth, state, portal.srv.URL)
			_, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
			if !errors.Is(err, ErrChallenge) {
				t.Fatalf("err = %v, want ErrChallenge", err)
			}
			for _, other := range []error{ErrRetryable, ErrTerminal, ErrPossiblySpent} {
				if errors.Is(err, other) {
					t.Fatalf("challenge error %v also matches %v", err, other)
				}
			}
			if strings.Contains(err.Error(), "complete the challenge") {
				t.Fatalf("challenge error echoes portal description: %v", err)
			}
			if portal.posts.Load() != 1 {
				t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
			}
			if j, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || !ok || j.Phase != PhaseAnswered || j.Status != tc.status {
				t.Fatalf("journal = %+v ok=%v err=%v; want the 428/challenge answer kept", j, ok, jerr)
			}
			if _, ok, qerr := ReadQuarantine(state); qerr != nil || ok {
				t.Fatalf("quarantine ok=%v err=%v; a challenge is not a terminal refusal", ok, qerr)
			}

			// A second refresh and a replay both see the journal and refuse
			// without another POST or removing the record.
			restarted := testRefresher(auth, state, portal.srv.URL)
			if _, _, err := restarted.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: testChainID("old-refresh")}); !errors.Is(err, ErrChallenge) {
				t.Fatalf("second refresh err = %v, want ErrChallenge", err)
			}
			if _, err := restarted.Replay(); !errors.Is(err, ErrChallenge) {
				t.Fatalf("Replay err = %v, want ErrChallenge", err)
			}
			if portal.posts.Load() != 1 {
				t.Fatalf("POSTs after retry/replay = %d, want 1", portal.posts.Load())
			}
			if _, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || !ok {
				t.Fatalf("challenge journal after retry: ok=%v err=%v, want it kept", ok, jerr)
			}
		})
	}
}
