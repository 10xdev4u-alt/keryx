package cred

import (
	"context"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRefreshRefusesBeforeThePOSTAtTheLastEpoch: a credential at the last epoch
// cannot record a rotation, because the answer's epoch would wrap. Posting would
// spend the single-use token and lose it, so the refusal comes before the
// journal and before any request.
func TestRefreshRefusesBeforeThePOSTAtTheLastEpoch(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(-time.Minute), math.MaxInt64)
	before, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("a credential at the last epoch reached the portal")
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)

	_, _, err = r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	if !errors.Is(err, ErrEpochExhausted) {
		t.Fatalf("err = %v, want ErrEpochExhausted", err)
	}
	if got := portal.posts.Load(); got != 0 {
		t.Fatalf("posts = %d, want 0: nothing may be spent at the last epoch", got)
	}
	after, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("the authority changed under a refusal")
	}
	if _, err := os.Stat(r.journalPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a journal was written before the refusal: %v", err)
	}
}

// TestReplayDoesNotCallAnUnappliedAnswerAppliedAtTheLastEpoch: the "already
// applied" test is j.Epoch < disk.Epoch, not j.Epoch+1 <= disk.Epoch, because
// the addition wraps to a negative at the last epoch and would call an answer
// that was never written applied — discarding the journal and reporting the old,
// spent token as current.
func TestReplayDoesNotCallAnUnappliedAnswerAppliedAtTheLastEpoch(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(-time.Minute), math.MaxInt64)
	r := testRefresher(auth, filepath.Join(dir, "state"), "")
	journal := Journal{
		Phase:              PhaseAnswered,
		Epoch:              math.MaxInt64,
		SentAt:             testNow(),
		RefreshFingerprint: Fingerprint("old-refresh"),
		AnsweredAt:         testNow(),
		Status:             200,
		Body:               tokenAnswer("new-access", "new-refresh", 3600),
	}
	if err := WriteJournal(r.journalPath(), journal); err != nil {
		t.Fatal(err)
	}

	outcome, err := r.Replay()
	if err == nil || outcome == OutcomeAlreadyApplied {
		t.Fatalf("Replay = %q, %v; an answer that was never written was reported as applied", outcome, err)
	}
	if !errors.Is(err, ErrEpochExhausted) {
		t.Fatalf("err = %v, want ErrEpochExhausted", err)
	}
	if _, err := os.Stat(r.journalPath()); err != nil {
		t.Fatalf("the journal was removed under a refusal: %v", err)
	}
}
