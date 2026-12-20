//go:build unix && !aix && !solaris

package cred

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStatusReadLockAbsentThenAppears(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "auth.lock")

	lock, err := acquireStatusReadLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !lock.stillValid(lockPath) {
		t.Fatal("an absent lock file that is still absent must be valid")
	}
	// A writer creates auth.lock before touching any state; if it appears while
	// the read was in flight, the observations may span two generations.
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if lock.stillValid(lockPath) {
		t.Fatal("an absent lock file that appeared during the read must be invalid")
	}
	lock.release()
}

func TestReadStatusLockAppearingMidReadIsStateChanging(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
	state := filepath.Join(dir, "state")
	writeStatusWitness(t, state, 7, Fingerprint("refresh"))

	old := statusAfterRead
	t.Cleanup(func() { statusAfterRead = old })
	statusAfterRead = func() {
		statusAfterRead = func() {}
		if err := os.WriteFile(AuthLockPath(auth), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap := ReadStatus(auth, state, now)
	if snap.State != StateUnknown || snap.Reason != ReasonStateChanging || snap.Authority != PresenceUnknown {
		t.Fatalf("snapshot = %+v, want UNKNOWN state_changing when auth.lock appears mid-read", snap)
	}
}

func TestStatusReadLockHeldByWriterIsBusy(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "auth.lock")
	held, err := acquireLock(lockPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()

	if _, err := acquireStatusReadLock(lockPath); !errors.Is(err, errStatusLockBusy) {
		t.Fatalf("acquireStatusReadLock while exclusive lock held = %v, want errStatusLockBusy", err)
	}
}

func TestReadStatusRefusesTornSnapshotWhileWriterHoldsLock(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	// The half-done login state: new authority at epoch 1 beside the old chain's
	// witness at epoch 8, which looks REGRESSED when read without exclusion.
	auth := writeAuth(t, dir, "new-access", "new-refresh", now.Add(time.Hour), 1)
	state := filepath.Join(dir, "state")
	writeStatusWitness(t, state, 8, Fingerprint("old-refresh"))

	var during StatusSnapshot
	err := WithAuthLock(auth, 0, func() error {
		during = ReadStatus(auth, state, now)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if during.State != StateUnknown || during.Reason != ReasonStateChanging {
		t.Fatalf("snapshot while login holds auth.lock = %+v, want UNKNOWN state_changing (not a login recommendation)", during)
	}
	if during.Authority != PresenceUnknown || during.JournalPhase != JournalPhaseUnknown || during.Witness != PresenceUnknown {
		t.Fatalf("unread presences = %q/%q/%q, want all unknown", during.Authority, during.JournalPhase, during.Witness)
	}

	// Once login finishes replacing the witness, status reads the consistent pair.
	writeStatusWitness(t, state, 1, Fingerprint("new-refresh"))
	after := ReadStatus(auth, state, now)
	if after.State != StateOK {
		t.Fatalf("snapshot after login = %+v, want OK", after)
	}
}

func TestReadStatusUnreadableLockIsUnverifiable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open a mode-000 lock file")
	}
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
	state := filepath.Join(dir, "state")
	lockPath := AuthLockPath(auth)
	if err := os.WriteFile(lockPath, nil, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockPath, 0o600) })

	snap := ReadStatus(auth, state, now)
	if snap.State != StateUnknown || snap.Reason != ReasonLockUnverifiable || snap.Authority != PresenceUnknown {
		t.Fatalf("snapshot = %+v, want UNKNOWN lock_unverifiable with unknown presences", snap)
	}
}
