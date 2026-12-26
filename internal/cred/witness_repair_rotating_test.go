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

// seedRotatingAppliedState builds the on-disk state left when a rotating 200
// answer was written to the authority but the process stopped (or the witness
// write failed) before recordHighWater and the journal unlink. The authority is
// at epoch 4 with the rotated token R2; the witness is still epoch 3/R1 and the
// journal carries the pre-refresh fingerprint R1.
func seedRotatingAppliedState(t *testing.T, phase Phase) (auth, state, journalPath, chain string) {
	t.Helper()
	dir := t.TempDir()
	state = filepath.Join(dir, "state")
	now := testNow()
	chain = testChainID("R1")
	auth = writeAuth(t, dir, "old-access", "R1", now.Add(time.Hour), 3)
	seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("R1"), ChainID: chain})
	if err := Write(auth, Credential{
		AccessToken:  "new-access",
		RefreshToken: "R2",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    now.Add(time.Hour),
		Epoch:        4,
		ChainID:      chain,
	}); err != nil {
		t.Fatal(err)
	}
	journalPath = JournalPath(state)
	j := Journal{
		Phase:              phase,
		Epoch:              3,
		SentAt:             now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R1"),
		ChainID:            chain,
	}
	if phase == PhaseAnswered {
		j.AnsweredAt = now.Add(-time.Minute)
		j.Status = http.StatusOK
		j.Body = tokenAnswer("new-access", "R2", 3600)
	}
	if err := WriteJournal(journalPath, j); err != nil {
		t.Fatal(err)
	}
	return auth, state, journalPath, chain
}

func assertRestoreRefusedAfterRepair(t *testing.T, auth, state string, portal *portalStub) {
	t.Helper()
	bak, err := os.ReadFile(auth + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auth, bak, 0o600); err != nil {
		t.Fatal(err)
	}
	if snap := ReadStatus(auth, state, testNow()); snap.State != StateRegressed {
		t.Fatalf("status after restoring the .bak = %s/%s, want REGRESSED (witness epoch must be ahead)", snap.State, snap.Reason)
	}
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("Refresh after restoring the .bak: err = %v, want ErrEpochRegressed", err)
	}
	if got := portal.posts.Load(); got != 0 {
		t.Fatalf("POSTs = %d after restoring the spent .bak, want 0", got)
	}
}

// TestReplayRepairsWitnessForRotatingAlreadyAppliedAnswer: a rotating 200
// journal names the pre-refresh token R1 while the authority already carries
// R2 at epoch 4. Replay must recognize the answer as already applied from the
// epoch, repair the witness before unlinking the journal, and leave the .bak
// refused.
func TestReplayRepairsWitnessForRotatingAlreadyAppliedAnswer(t *testing.T) {
	auth, state, journalPath, chain := seedRotatingAppliedState(t, PhaseAnswered)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("Replay POSTed instead of retiring the applied rotating journal")
		fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeAlreadyApplied {
		t.Fatalf("Replay = %q, %v; want already_applied", outcome, err)
	}
	if _, ok, err := ReadJournal(journalPath); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired after the witness repair", ok, err)
	}
	want := highWater{Epoch: 4, Fingerprint: Fingerprint("R2"), ChainID: chain}
	if got := readWitness(t, state); got != want {
		t.Fatalf("witness = %+v, want %+v", got, want)
	}
	if got := portal.posts.Load(); got != 0 {
		t.Fatalf("POSTs = %d, want 0", got)
	}
	assertRestoreRefusedAfterRepair(t, auth, state, portal)
}

// TestTickerRefreshRepairsWitnessForRotatingAlreadyAppliedAnswer: the next
// ticker tick (no restart) must finish the witness repair and retire the
// journal without POSTing, even though the access token is not due.
func TestTickerRefreshRepairsWitnessForRotatingAlreadyAppliedAnswer(t *testing.T) {
	auth, state, journalPath, chain := seedRotatingAppliedState(t, PhaseAnswered)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("ticker Refresh POSTed instead of retiring the applied rotating journal")
		fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	if err != nil || outcome != OutcomeAlreadyApplied {
		t.Fatalf("Refresh = outcome %q err %v, want already_applied", outcome, err)
	}
	if got.RefreshToken != "R2" || got.AccessToken != "new-access" {
		t.Fatalf("returned credential = %q/%q, want the authority's R2 grant", got.AccessToken, got.RefreshToken)
	}
	if _, ok, err := ReadJournal(journalPath); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired", ok, err)
	}
	want := highWater{Epoch: 4, Fingerprint: Fingerprint("R2"), ChainID: chain}
	if got := readWitness(t, state); got != want {
		t.Fatalf("witness = %+v, want %+v", got, want)
	}
	if got := portal.posts.Load(); got != 0 {
		t.Fatalf("POSTs = %d, want 0", got)
	}
	assertRestoreRefusedAfterRepair(t, auth, state, portal)
}

// TestRotatingAlreadyAppliedKeepsJournalWhenWitnessRepairFails: the journal is
// the only record of the un-repaired witness. A failed repair must keep it so
// a later replay can finish; once the witness path is usable again, repair and
// retirement succeed.
func TestRotatingAlreadyAppliedKeepsJournalWhenWitnessRepairFails(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	now := testNow()
	chain := testChainID("R1")
	auth := writeAuth(t, dir, "old-access", "R1", now.Add(time.Hour), 3)
	if err := Write(auth, Credential{
		AccessToken: "new-access", RefreshToken: "R2", TokenType: "Bearer", Scope: "inference:invoke",
		ExpiresAt: now.Add(time.Hour), Epoch: 4, ChainID: chain,
	}); err != nil {
		t.Fatal(err)
	}
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase: PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R1"), Status: http.StatusOK,
		Body: tokenAnswer("new-access", "R2", 3600), ChainID: chain,
	}); err != nil {
		t.Fatal(err)
	}
	// A directory at the witness path makes recordHighWater fail while the
	// journal unlink in the same directory would still work.
	if err := os.MkdirAll(filepath.Join(state, "credential-epoch", "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	_, _, handled, err := r.resolveJournalLocked(disk, false)
	if handled || err == nil {
		t.Fatalf("resolveJournalLocked handled=%v err=%v, want a witness repair error and handled=false", handled, err)
	}
	if j, ok, jerr := ReadJournal(path); jerr != nil || !ok || j.Phase != PhaseAnswered {
		t.Fatalf("journal = %+v ok=%v err=%v; want it kept until the witness repair succeeds", j, ok, jerr)
	}
	if err := os.RemoveAll(filepath.Join(state, "credential-epoch")); err != nil {
		t.Fatal(err)
	}
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeAlreadyApplied {
		t.Fatalf("Replay after the witness path became usable = %q, %v; want already_applied", outcome, err)
	}
	if got := readWitness(t, state); got.Epoch != 4 || got.Fingerprint != Fingerprint("R2") || got.ChainID != chain {
		t.Fatalf("witness = %+v, want epoch 4/R2/chain %q", got, chain)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want retired after the repaired replay", ok, err)
	}
}

// TestSupersededSentJournalRepairsWitness: a sent journal whose authority
// moved to a later epoch on the same chain is obsolete, but it must still
// advance the witness before it is removed or a restored .bak could be posted.
func TestSupersededSentJournalRepairsWitness(t *testing.T) {
	auth, state, journalPath, chain := seedRotatingAppliedState(t, PhaseSent)
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("Replay POSTed from a superseded sent journal")
		fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none from the superseded sent journal", outcome, err)
	}
	if _, ok, err := ReadJournal(journalPath); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired", ok, err)
	}
	want := highWater{Epoch: 4, Fingerprint: Fingerprint("R2"), ChainID: chain}
	if got := readWitness(t, state); got != want {
		t.Fatalf("witness = %+v, want %+v", got, want)
	}
	if got := portal.posts.Load(); got != 0 {
		t.Fatalf("POSTs = %d, want 0", got)
	}
	assertRestoreRefusedAfterRepair(t, auth, state, portal)
}

// TestOlderJournalFromAnotherChainIsStaleNotApplied: after a new login replaced
// the chain, an older answered 200 journal from the previous chain is stale
// even though its epoch is lower than the new authority's. It must be removed
// without being reported as an already-applied answer of the current chain.
func TestOlderJournalFromAnotherChainIsStaleNotApplied(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	now := testNow()
	auth := writeAuth(t, dir, "new-access", "R2", now.Add(time.Hour), 3)
	newChain := testChainID("R2")
	seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("R2"), ChainID: newChain})
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase: PhaseAnswered, Epoch: 2, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R1"), Status: http.StatusOK,
		Body: tokenAnswer("old-access", "R2", 3600), ChainID: testChainID("R1"),
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none for an older journal of another chain", outcome, err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want the stale journal removed", ok, err)
	}
	want := highWater{Epoch: 3, Fingerprint: Fingerprint("R2"), ChainID: newChain}
	if got := readWitness(t, state); got != want {
		t.Fatalf("witness = %+v, want it left as %+v", got, want)
	}
}

// TestLegacyJournalDoesNotCreateChainlessWitnessForMarkedAuthority: a new login
// stores the authority with a chain marker but fails before writing its witness,
// while an older chainless journal remains. Boot replay must discard that stale
// journal without creating a chainless witness beside the marked authority: the
// next reader would reject it as chain_unvouched with no journal left to
// validate a legacy repair. The next refresh of the new grant must work.
func TestLegacyJournalDoesNotCreateChainlessWitnessForMarkedAuthority(t *testing.T) {
	for _, phase := range []Phase{PhaseSent, PhaseAnswered} {
		t.Run(string(phase), func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			now := testNow()
			// New login authority: epoch 4, R2, chain C2; witness write failed (absent).
			auth := writeAuth(t, dir, "new-access", "R2", now.Add(time.Hour), 4)
			path := JournalPath(state)
			j := Journal{
				Phase:              phase,
				Epoch:              3,
				SentAt:             now.Add(-time.Minute),
				RefreshFingerprint: Fingerprint("R1"), // legacy journal, no ChainID
			}
			if phase == PhaseAnswered {
				j.AnsweredAt = now.Add(-time.Minute)
				j.Status = http.StatusOK
				j.Body = tokenAnswer("legacy-access", "legacy-next", 3600)
			}
			if err := WriteJournal(path, j); err != nil {
				t.Fatal(err)
			}
			var posted string
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				posted = r.Header.Get("x-nous-refresh-token")
				fmt.Fprint(w, tokenAnswer("next-access", "R3", 3600))
			})
			r := testRefresher(auth, state, portal.srv.URL)
			outcome, err := r.Replay()
			if err != nil || outcome != OutcomeNone {
				t.Fatalf("Replay = %q, %v; want none for a stale legacy journal", outcome, err)
			}
			if _, ok, err := ReadJournal(path); ok || err != nil {
				t.Fatalf("journal ok=%v err=%v, want the stale legacy journal removed", ok, err)
			}
			if _, err := os.Stat(WitnessPath(state)); !os.IsNotExist(err) {
				t.Fatalf("a chainless journal created a witness beside the marked authority: %v", err)
			}
			got, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
			if err != nil || outcome != OutcomeRefreshed {
				t.Fatalf("Refresh after Replay = %q, %v; want the new grant refreshed", outcome, err)
			}
			if got.RefreshToken != "R3" || posted != "R2" || portal.posts.Load() != 1 {
				t.Fatalf("refresh got %q posted %q posts %d; want R3 from one POST of the new grant R2", got.RefreshToken, posted, portal.posts.Load())
			}
			hw := readWitness(t, state)
			want := highWater{Epoch: 5, Fingerprint: Fingerprint("R3"), ChainID: testChainID("R2")}
			if hw != want {
				t.Fatalf("witness = %+v, want %+v after the new grant's refresh", hw, want)
			}
		})
	}
}

// TestChainlessSupersededAnsweredJournalIsHistoryNotAlreadyApplied: a chainless
// legacy 200 journal one epoch behind an unmarked authority still repairs the
// witness and retires, but it cannot name the active chain, so it is history
// (OutcomeNone) and Refresh continues rather than claiming already_applied.
func TestChainlessSupersededAnsweredJournalIsHistoryNotAlreadyApplied(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	now := testNow()
	auth := filepath.Join(dir, "auth.json")
	if err := Create(auth, Credential{
		AccessToken: "new-access", RefreshToken: "R2", TokenType: "Bearer", Scope: "inference:invoke",
		ExpiresAt: now.Add(time.Hour), Epoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase: PhaseAnswered, Epoch: 0, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R1"), Status: http.StatusOK,
		Body: tokenAnswer("new-access", "R2", 3600),
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none for a chainless journal (history, not already_applied)", outcome, err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired after the witness repair", ok, err)
	}
	want := highWater{Epoch: 1, Fingerprint: Fingerprint("R2")}
	if got := readWitness(t, state); got != want {
		t.Fatalf("witness = %+v, want %+v repaired from the unmarked authority", got, want)
	}
}

// TestLegacyChainlessJournalWithMatchingFingerprintDoesNotCreateChainlessWitness:
// even when the fingerprint matches, a chainless legacy 200 journal repairs and
// retires as history (OutcomeNone, Refresh continues), never reports
// already_applied, and must not initialize a chainless witness beside a
// chain-carrying authority. Leaving the witness absent keeps the authority
// readable (verifyChainWitness trusts a missing witness) instead of turning it
// into chain_unvouched after the journal is gone.
func TestLegacyChainlessJournalWithMatchingFingerprintDoesNotCreateChainlessWitness(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	now := testNow()
	auth := writeAuth(t, dir, "new-access", "R2", now.Add(time.Hour), 4)
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase: PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R2"), Status: http.StatusOK,
		Body: tokenAnswer("new-access", "R2", 3600),
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none for the chainless legacy journal (history, not already_applied)", outcome, err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired", ok, err)
	}
	if _, err := os.Stat(WitnessPath(state)); !os.IsNotExist(err) {
		t.Fatalf("a chainless witness was created beside the marked authority: %v", err)
	}
	got, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
	if err != nil || outcome != OutcomeNone || got.RefreshToken != "R2" {
		t.Fatalf("Refresh after Replay = %q, %v, token %q; want none with the authority readable (no chain_unvouched)", outcome, err, got.RefreshToken)
	}
}

// TestSupersededAnsweredRejectionRepairsWitness: a non-200 answered journal
// (possibly-spent 500 or an unanswered browser challenge) superseded by a later
// authority epoch on the same chain must still repair the witness before it is
// retired. Otherwise a restored .bak from the journal's epoch passes the
// restore check and POSTs the spent token, just as with an answered 200.
func TestSupersededAnsweredRejectionRepairsWitness(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, 428 /* challenge_required */} {
		t.Run(fmt.Sprintf("status %d", status), func(t *testing.T) {
			auth, state, journalPath, chain := seedRotatingAppliedState(t, PhaseAnswered)
			now := testNow()
			if err := WriteJournal(journalPath, Journal{
				Phase: PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: Fingerprint("R1"), Status: status, Body: `{"error":"superseded"}`,
				ChainID: chain,
			}); err != nil {
				t.Fatal(err)
			}
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("Replay POSTed from a superseded rejected journal")
				fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
			})
			r := testRefresher(auth, state, portal.srv.URL)
			outcome, err := r.Replay()
			if err != nil || outcome != OutcomeNone {
				t.Fatalf("Replay = %q, %v; want none from the superseded rejection", outcome, err)
			}
			if _, ok, err := ReadJournal(journalPath); ok || err != nil {
				t.Fatalf("journal ok=%v err=%v, want it retired", ok, err)
			}
			want := highWater{Epoch: 4, Fingerprint: Fingerprint("R2"), ChainID: chain}
			if got := readWitness(t, state); got != want {
				t.Fatalf("witness = %+v, want %+v repaired before the journal was retired", got, want)
			}
			if got := portal.posts.Load(); got != 0 {
				t.Fatalf("POSTs = %d, want 0", got)
			}
			assertRestoreRefusedAfterRepair(t, auth, state, portal)
		})
	}
}

// TestSameFingerprintForeignChainJournalIsStaleNotApplied: even when the
// refresh-token fingerprint happens to match, a journal naming another login
// chain is stale for a chain-carrying authority. It must be discarded without
// being reported as an applied answer.
func TestSameFingerprintForeignChainJournalIsStaleNotApplied(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	now := testNow()
	auth := writeAuth(t, dir, "new-access", "R2", now.Add(time.Hour), 4)
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase: PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R2"), Status: http.StatusOK,
		Body: tokenAnswer("old-access", "old-next", 3600), ChainID: testChainID("R1"),
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none for a foreign-chain journal", outcome, err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want the stale foreign-chain journal removed", ok, err)
	}
	if _, err := os.Stat(WitnessPath(state)); !os.IsNotExist(err) {
		t.Fatalf("a foreign-chain journal created a witness: %v", err)
	}
}

// TestLegacyChainlessJournalRepairsExistingWitness: a chainless legacy journal
// beside an existing same-chain witness must still advance that witness before
// it is retired. Skipping the repair because the journal does not name the
// chain would reopen the .bak restore hole whenever the witness is stale.
func TestLegacyChainlessJournalRepairsExistingWitness(t *testing.T) {
	auth, state, path, chain := seedRotatingAppliedState(t, PhaseAnswered)
	now := testNow()
	// Replace the current-build journal with a legacy chainless one: same
	// authority E+1/R2/C, existing witness E/R1/C, but the journal does not name C.
	if err := WriteJournal(path, Journal{
		Phase: PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R1"), Status: http.StatusOK,
		Body: tokenAnswer("new-access", "R2", 3600),
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("Replay POSTed")
		fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none for the chainless legacy journal", outcome, err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired", ok, err)
	}
	want := highWater{Epoch: 4, Fingerprint: Fingerprint("R2"), ChainID: chain}
	if got := readWitness(t, state); got != want {
		t.Fatalf("witness = %+v, want %+v repaired before retiring the legacy journal", got, want)
	}
	assertRestoreRefusedAfterRepair(t, auth, state, portal)
}

// TestSupersededAnsweredJournalFurtherAheadIsHistory: a same-chain 200 journal
// more than one epoch behind the authority repairs the witness and retires as
// history (OutcomeNone), never as the answer the authority carries
// (OutcomeAlreadyApplied).
func TestSupersededAnsweredJournalFurtherAheadIsHistory(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	now := testNow()
	auth := writeAuth(t, dir, "newer-access", "R3", now.Add(time.Hour), 6)
	chain := testChainID("R3")
	seedWitness(t, state, highWater{Epoch: 4, Fingerprint: Fingerprint("R2"), ChainID: chain})
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase: PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
		RefreshFingerprint: Fingerprint("R1"), Status: http.StatusOK,
		Body: tokenAnswer("applied-access", "R2", 3600), ChainID: chain,
	}); err != nil {
		t.Fatal(err)
	}
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none for a journal more than one epoch behind", outcome, err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired after the witness repair", ok, err)
	}
	want := highWater{Epoch: 6, Fingerprint: Fingerprint("R3"), ChainID: chain}
	if got := readWitness(t, state); got != want {
		t.Fatalf("witness = %+v, want %+v repaired from the authority", got, want)
	}
}
