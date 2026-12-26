package cred

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadWitnessEmptyStateDirAndFields(t *testing.T) {
	if _, ok, err := ReadWitness(""); ok || err == nil {
		t.Fatalf("ReadWitness(\"\") = ok=%v err=%v, want a caller error", ok, err)
	} else if errors.Is(err, ErrWitnessUnreadable) {
		t.Fatalf("empty state dir = %v, want a caller error, not ErrWitnessUnreadable", err)
	}
	state := filepath.Join(t.TempDir(), "state")
	seedWitness(t, state, highWater{Epoch: 7, Fingerprint: Fingerprint("chain-refresh")})
	w, ok, err := ReadWitness(state)
	if err != nil || !ok {
		t.Fatalf("ReadWitness ok=%v err=%v, want the seeded witness", ok, err)
	}
	if w.Epoch != 7 || w.Fingerprint != Fingerprint("chain-refresh") {
		t.Fatalf("ReadWitness = %+v, want epoch 7 and the seeded fingerprint", w)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, ok, err := ReadWitness(missing); ok || err != nil {
		t.Fatalf("ReadWitness(missing) = ok=%v err=%v, want absent without error", ok, err)
	}
}

func readWitness(t *testing.T, stateDir string) highWater {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "credential-epoch"))
	if err != nil {
		t.Fatal(err)
	}
	var hw highWater
	if err := json.Unmarshal(raw, &hw); err != nil {
		t.Fatal(err)
	}
	return hw
}
func seedWitness(t *testing.T, stateDir string, hw highWater) {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(hw)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(stateDir, "credential-epoch"), append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
}

// TestStoreLoginReportsAWitnessItCouldNotWrite: the authority is the credential;
// the witness is the repair. A login that stored the first and not the second has
// to say so instead of claiming an epoch_regressed repair it did not make.
func TestStoreLoginReportsAWitnessItCouldNotWrite(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	// A dangling link is a state directory that cannot be created or written, and
	// it reads as "no witness", so the pre-write check passes and the failure
	// lands after the authority is durable. It fails the same way as root.
	state := filepath.Join(dir, "state")
	if err := os.Symlink(filepath.Join(dir, "missing"), state); err != nil {
		t.Fatal(err)
	}
	auth := filepath.Join(dir, "auth.json")
	c := Credential{AccessToken: "fresh-access", RefreshToken: "fresh-refresh", ExpiresAt: now.Add(time.Hour)}

	stored, err := StoreLogin(auth, state, c, 0, now)
	if !errors.Is(err, ErrStoredUnwitnessed) {
		t.Fatalf("err = %v, want ErrStoredUnwitnessed", err)
	}
	if stored.Epoch != 1 {
		t.Fatalf("stored epoch = %d, want 1: the authority is real", stored.Epoch)
	}
	if got, readErr := Read(auth); readErr != nil || got.RefreshToken != "fresh-refresh" {
		t.Fatalf("authority = %+v, %v; want the pasted grant stored", got, readErr)
	}
}

// TestStoreLoginRefusesACorruptWitness: an unreadable witness is evidence of a
// state this program does not understand. A login is a deliberate replacement of
// the credential, not of the witness's bytes, so it refuses before writing.
func TestStoreLoginRefusesACorruptWitness(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(filepath.Join(state, "credential-epoch"), 0o700); err != nil {
		t.Fatal(err)
	}
	auth := writeAuth(t, dir, "old-access", "old-refresh", now.Add(time.Hour), 3)
	before, _ := os.ReadFile(auth)

	c := Credential{AccessToken: "fresh-access", RefreshToken: "fresh-refresh", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrWitnessUnreadable) {
		t.Fatalf("err = %v, want ErrWitnessUnreadable", err)
	}
	if after, _ := os.ReadFile(auth); string(after) != string(before) {
		t.Fatal("the authority changed under a witness it could not read")
	}
}

// TestStoreLoginRefusesTheSameChainPastedBack: pasting the file's own token back
// is not a login. The epoch would rise while the chain did not, and the store
// would leave a credential every later refresh posts as spent.
func TestStoreLoginRefusesTheSameChainPastedBack(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "restored-access", "restored-refresh", now.Add(time.Hour), 1)
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("restored-refresh")})
	before, _ := os.ReadFile(auth)

	c := Credential{AccessToken: "restored-access", RefreshToken: "restored-refresh", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("err = %v, want ErrLoginRefused", err)
	}
	if after, _ := os.ReadFile(auth); string(after) != string(before) {
		t.Fatal("the authority changed when the pasted token was the one it already carried")
	}
}

// TestStoreLoginRefusesAPastedSnapshot: a document stamped with an epoch older
// than the authority is the `.bak` this store keeps. Its token was spent by the
// refresh that produced the current one, so storing it would point the witness at
// a spent chain and have the next refresh post it.
func TestStoreLoginRefusesAPastedSnapshot(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	auth := writeAuth(t, dir, "cur-access", "cur-refresh", now.Add(time.Hour), 5)
	before, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	snap := fmt.Sprintf(`{"providers":{"nous":{"access_token":"old-access","refresh_token":"old-refresh","expires_at":%q,"credential_epoch":4}}}`,
		now.Add(time.Hour).Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(snap), now)
	if err != nil {
		t.Fatal(err)
	}
	if !c.EpochSet || c.Epoch != 4 {
		t.Fatalf("Epoch = %d (set %v), want the document's 4", c.Epoch, c.EpochSet)
	}
	_, err = StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
	if !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed: an older document is a spent snapshot", err)
	}
	after, _ := os.ReadFile(auth)
	if string(after) != string(before) {
		t.Fatal("the authority changed under a refused snapshot")
	}
}

// TestStoreLoginAcceptsADocumentWithNoEpoch: a Hermes-era file carries no epoch,
// so there is nothing to compare and a paste of its chain is a login. The
// snapshot rule must not become "only a Keryx-written document may be pasted".
func TestStoreLoginAcceptsADocumentWithNoEpoch(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	auth := writeAuth(t, dir, "cur-access", "cur-refresh", now.Add(time.Hour), 5)
	doc := fmt.Sprintf(`{"providers":{"nous":{"access_token":"hermes-access","refresh_token":"hermes-refresh","expires_at":%q}}}`,
		now.Add(time.Hour).Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(doc), now)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
	if err != nil {
		t.Fatalf("a document with no epoch was refused: %v", err)
	}
	if stored.Epoch != 6 {
		t.Fatalf("epoch = %d, want 6: a login is still the next epoch", stored.Epoch)
	}
}

// TestStoreLoginRepairsAWitnessAboveTheNewEpoch: the non-rotating-portal
// recovery the runbook prescribes — move the authority aside, log in, Create at
// epoch 1. The witness still names this chain at the old, higher epoch, and the
// login must replace it: a login that left it would report success for a
// credential every refresh refuses, and a second login could not fix it (the
// authority now carries the same token, so that is ErrLoginRefused).
func TestStoreLoginRepairsAWitnessAboveTheNewEpoch(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	grant := Credential{
		AccessToken:  jwtWithExp(now.Add(time.Hour)),
		RefreshToken: "same-chain",
		ExpiresAt:    now.Add(time.Hour),
		ObtainedAt:   now,
		ExpiresIn:    3600,
	}
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("same-chain")})

	stored, err := StoreLogin(auth, state, grant, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	// The repair continues the witness's epoch for the chain it names, so the
	// files the witness already refused stay refused.
	if stored.Epoch != 6 {
		t.Fatalf("epoch = %d, want 6: the repair continues the witness", stored.Epoch)
	}
	witness := readWitness(t, state)
	if witness.Epoch != 6 || witness.Fingerprint != Fingerprint("same-chain") {
		t.Fatalf("witness = %+v, want the new chain at epoch 6: the login is the repair", witness)
	}
	// The state that matters: the refresh's restore check accepts the file.
	r := &Refresher{AuthPath: auth, StateDir: state}
	c, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.refuseRestore(c); err != nil {
		t.Fatalf("refuseRestore = %v; the login reported success for a credential refresh would refuse", err)
	}
}

// TestStoreLoginRefusesADocumentOlderThanTheWitness: with the authority gone,
// the witness is the only record of what was already applied. A document stamped
// below it, for a different chain, is the spent snapshot the epoch check catches
// when the authority is present.
func TestStoreLoginRefusesADocumentOlderThanTheWitness(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("current-chain")})

	snap := fmt.Sprintf(`{"providers":{"nous":{"access_token":"old-access","refresh_token":"old-chain","expires_at":%q,"credential_epoch":4}}}`,
		now.Add(time.Hour).Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(snap), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed: a document below the witness is older than what the daemon applied", err)
	}
	if _, err := os.Stat(auth); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the authority was created under a refused snapshot: %v", err)
	}
	if witness := readWitness(t, state); witness.Epoch != 5 {
		t.Fatalf("witness = %+v, want the seeded 5: a refusal writes nothing", witness)
	}
}

// TestStoreLoginContinuesTheWitnessEpochForTheSameChain: the repair must not
// lower the counter. With the authority gone, the witness is the only record of
// what the daemon already applied; restarting the same chain at 1 makes the
// same chain's older files boot again, which refuseRestore covered before.
func TestStoreLoginContinuesTheWitnessEpochForTheSameChain(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("same-chain")})

	grant := Credential{
		AccessToken:  jwtWithExp(now.Add(time.Hour)),
		RefreshToken: "same-chain",
		ExpiresAt:    now.Add(time.Hour),
		ObtainedAt:   now,
		ExpiresIn:    3600,
	}
	stored, err := StoreLogin(auth, state, grant, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Epoch != 6 {
		t.Fatalf("epoch = %d, want 6: the repair continues the witness, it does not restart it", stored.Epoch)
	}
	if witness := readWitness(t, state); witness.Epoch != 6 {
		t.Fatalf("witness = %+v, want epoch 6", witness)
	}

	// The property the counter exists for: an older file of this chain is refused.
	writeAuth(t, dir, "old-access", "same-chain", now.Add(time.Hour), 4)
	c, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	r := &Refresher{AuthPath: auth, StateDir: state}
	if err := r.refuseRestore(c); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("refuseRestore = %v, want ErrEpochRegressed: the repair re-admitted an epoch-4 snapshot", err)
	}

	t.Run("a different chain still starts at 1", func(t *testing.T) {
		dir := t.TempDir()
		state := filepath.Join(dir, "state")
		auth := filepath.Join(dir, "auth.json")
		seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("other-chain")})
		fresh := grant
		fresh.RefreshToken = "new-chain"
		stored, err := StoreLogin(auth, state, fresh, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Epoch != 1 {
			t.Fatalf("epoch = %d, want 1: there is no epoch to continue for a new chain", stored.Epoch)
		}
	})
}

// TestStoreLoginRefusesAnExhaustedWitness: a stored credential must leave its
// next refresh one epoch to write. Continuing a witness that has no room would
// hand the daemon a counter that cannot advance, and every refresh would refuse.
// Nothing is written: the witness is evidence of a hand-edited state.
func TestStoreLoginRefusesAnExhaustedWitness(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	seedWitness(t, state, highWater{Epoch: math.MaxInt64 - 1, Fingerprint: Fingerprint("same-chain")})

	c := Credential{AccessToken: "fresh-access", RefreshToken: "same-chain", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrEpochExhausted) {
		t.Fatalf("err = %v, want ErrEpochExhausted", err)
	}
	if _, err := os.Stat(auth); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an authority was written under an exhausted witness: %v", err)
	}
	if got := readWitness(t, state); got.Epoch != math.MaxInt64-1 {
		t.Fatalf("witness = %d, want the seeded value: a refusal writes nothing", got.Epoch)
	}
}

// TestStoreLoginRefusesAnAuthorityAtTheTopEpoch: the existing-authority branch
// also adds one to a counter it did not create. At the top of the range the
// addition wraps, Write refuses a regression, and the operator is shown a
// negative epoch with advice about a spent chain. The state is hand-edited, but
// it is still the same rule: refuse a counter that cannot advance.
func TestStoreLoginRefusesAnAuthorityAtTheTopEpoch(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "cur-access", "cur-refresh", now.Add(time.Hour), math.MaxInt64)
	before, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}

	c := Credential{AccessToken: "new-access", RefreshToken: "new-refresh", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrEpochExhausted) {
		t.Fatalf("err = %v, want ErrEpochExhausted", err)
	}
	after, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("the authority changed under an exhausted counter")
	}
	if _, err := os.Stat(filepath.Join(state, "credential-epoch")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a witness was written under a refusal: %v", err)
	}

	// One below still stores the last increment, which a refresh can use once.
	t.Run("MaxInt64-2 still advances", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "cur-access", "cur-refresh", now.Add(time.Hour), math.MaxInt64-2)
		stored, err := StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
		if err != nil {
			t.Fatalf("a counter with one increment left was refused: %v", err)
		}
		if stored.Epoch != math.MaxInt64-1 {
			t.Fatalf("epoch = %d, want MaxInt64-1", stored.Epoch)
		}
	})
}

// TestReplayRepairsTheWitnessForAnAlreadyAppliedAnswer: a write of the authority
// that failed to record its high-water epoch (for example after the authority
// rename) leaves the answered journal behind. Replay must repair the witness
// before it retires that journal, or a restored older credential would pass
// the rollback check while the service looks healed.
func TestReplayRepairsTheWitnessForAnAlreadyAppliedAnswer(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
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
	seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("old-refresh"), ChainID: testChainID("old-refresh")})
	path := JournalPath(state)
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
	r := testRefresher(auth, state, "http://127.0.0.1:1")
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeAlreadyApplied {
		t.Fatalf("Replay = %q, %v; want already_applied", outcome, err)
	}
	if _, ok, err := ReadJournal(path); ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want it retired after the witness repair", ok, err)
	}
	hw := readWitness(t, state)
	if hw.Epoch != 4 || hw.Fingerprint != Fingerprint("old-refresh") || hw.ChainID != testChainID("old-refresh") {
		t.Fatalf("witness = %+v, want the already-applied epoch 4 repaired on the same chain", hw)
	}
}

// TestAlreadyAppliedReplayKeepsJournalWhenWitnessRepairFails: the witness must
// be repaired before the answered journal is unlinked. A witness that cannot be
// written leaves the journal in place so a later replay can finish the repair.
func TestAlreadyAppliedReplayKeepsJournalWhenWitnessRepairFails(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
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
	path := JournalPath(state)
	if err := WriteJournal(path, Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             testNow().Add(-time.Minute),
		AnsweredAt:         testNow().Add(-time.Minute),
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             http.StatusOK,
		Body:               `{"access_token":"applied-access","expires_in":3600}`,
	}); err != nil {
		t.Fatal(err)
	}
	// A directory at the witness path makes recordHighWater fail while the
	// journal unlink in the same directory still works.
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
		t.Fatalf("handled=%v err=%v, want a witness repair error and handled=false", handled, err)
	}
	if j, ok, jerr := ReadJournal(path); jerr != nil || !ok || j.Phase != PhaseAnswered {
		t.Fatalf("journal = %+v ok=%v err=%v; want it kept until the witness repair succeeds", j, ok, jerr)
	}
}
