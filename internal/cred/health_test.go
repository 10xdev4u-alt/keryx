package cred

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReadHealthChainUnvouchedIsUnhealthyUntilValidatedRepair(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh-secret")
	chain := testChainID("refresh-secret")

	t.Run("unvouched chain is 503", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 2)
		state := filepath.Join(dir, "state")
		writeStatusWitnessChainless(t, state, 2, refreshFP)
		h := ReadHealth(auth, state, now)
		if h.OK || h.State != StateUnknown || h.Reason != ReasonChainUnvouched {
			t.Fatalf("health = %+v, want unhealthy UNKNOWN chain_unvouched", h)
		}
	})

	t.Run("validated partial-apply repair journal is healthy", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 2)
		state := filepath.Join(dir, "state")
		writeStatusWitnessChainless(t, state, 1, refreshFP)
		writeStatusJournal(t, state, Journal{
			Phase:              PhaseAnswered,
			Epoch:              1,
			SentAt:             now,
			AnsweredAt:         now,
			RefreshFingerprint: refreshFP,
			Status:             200,
			Body:               `{"access_token":"new-access"}`,
			ChainID:            chain,
		})
		h := ReadHealth(auth, state, now)
		if !h.OK || h.State != StateOK {
			t.Fatalf("health = %+v, want healthy OK for validated repair journal", h)
		}
	})
}

func TestReadHealthStateMapping(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh")

	cases := []struct {
		name       string
		setup      func(t *testing.T, auth, state string)
		wantOK     bool
		wantState  StatusState
		wantReason StatusReason
		wantPhase  JournalPhase
	}{
		{
			name: "OK is healthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
			},
			wantOK: true, wantState: StateOK, wantPhase: JournalPhaseNone,
		},
		{
			name: "EXPIRING is healthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(5*time.Minute), 7)
				writeStatusWitness(t, state, 7, refreshFP)
			},
			wantOK: true, wantState: StateExpiring, wantPhase: JournalPhaseNone,
		},
		{
			// EXPIRING is a status/ticker state, not a promise that expires_at is
			// in the future: with no blocking journal the refresh path and
			// ticker still own the grant, so /health stays 200 and reports
			// daemon/credential ownership rather than upstream reachability.
			name: "EXPIRING with an already-expired token stays healthy (refresh path open)",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(-time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
			},
			wantOK: true, wantState: StateExpiring, wantPhase: JournalPhaseNone,
		},
		{
			name: "sent journal with unexpired token is healthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(5*time.Minute), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseSent, Epoch: 7, SentAt: now, RefreshFingerprint: refreshFP,
				})
			},
			wantOK: true, wantState: StateUnknown, wantReason: ReasonJournalSent, wantPhase: JournalPhaseSent,
		},
		{
			name: "sent journal with expired token is unhealthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(-time.Second), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseSent, Epoch: 7, SentAt: now, RefreshFingerprint: refreshFP,
				})
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonJournalSent, wantPhase: JournalPhaseSent,
		},
		{
			name: "sent journal with token expiring exactly now is unhealthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now, 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseSent, Epoch: 7, SentAt: now, RefreshFingerprint: refreshFP,
				})
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonJournalSent, wantPhase: JournalPhaseSent,
		},
		{
			name: "possibly-spent journal with unexpired token is healthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(5*time.Minute), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseAnswered, Epoch: 7, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 500, Body: `{"error":"server_error"}`,
				})
			},
			wantOK: true, wantState: StateUnknown, wantReason: ReasonJournalPossiblySpent, wantPhase: JournalPhaseAnswered,
		},
		{
			name: "possibly-spent journal with expired token is unhealthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(-time.Second), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseAnswered, Epoch: 7, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 500, Body: `{"error":"server_error"}`,
				})
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonJournalPossiblySpent, wantPhase: JournalPhaseAnswered,
		},
		{
			name: "quarantined grant is unhealthy even with an unexpired token",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusQuarantine(t, state, Quarantine{
					RefreshFingerprint: refreshFP, Epoch: 7, EpochSet: true, Reason: "terminal_refusal",
				})
			},
			wantOK: false, wantState: StateQuarantined, wantPhase: JournalPhaseNone,
		},
		{
			name: "regressed witness is unhealthy even with an unexpired token",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 3)
				writeStatusWitness(t, state, 7, refreshFP)
			},
			wantOK: false, wantState: StateRegressed, wantPhase: JournalPhaseNone,
		},
		{
			name: "challenge journal is unhealthy even with an unexpired token",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseAnswered, Epoch: 7, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 428, Body: `{"error":"challenge_required"}`,
				})
			},
			wantOK: false, wantState: StateChallenge, wantPhase: JournalPhaseAnswered,
		},
		{
			name: "corrupt journal is unhealthy even with an unexpired token",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(JournalPath(state), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonJournalCorrupt, wantPhase: JournalPhaseCorrupt,
		},
		{
			name: "unreplayable answered 200 journal is unhealthy even with an unexpired token",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseAnswered, Epoch: 7, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 200, Body: `not-json`,
				})
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonJournalUnreplayable, wantPhase: JournalPhaseAnswered,
		},
		{
			name: "absent authority is unhealthy",
			setup: func(t *testing.T, auth, state string) {
				_ = auth
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonAuthorityAbsent, wantPhase: JournalPhaseNone,
		},
		{
			name: "unreadable authority is unhealthy",
			setup: func(t *testing.T, auth, state string) {
				if err := os.WriteFile(auth, []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonAuthorityUnreadable, wantPhase: JournalPhaseNone,
		},
		{
			name: "unreadable witness is unhealthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(WitnessPath(state), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonWitnessUnreadable, wantPhase: JournalPhaseNone,
		},
		{
			name: "unreadable quarantine is unhealthy",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(QuarantinePath(state), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantOK: false, wantState: StateUnknown, wantReason: ReasonQuarantineUnreadable, wantPhase: JournalPhaseNone,
		},
		{
			name: "journal ahead of authority is regressed",
			setup: func(t *testing.T, auth, state string) {
				writeAuth(t, filepath.Dir(auth), "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusJournal(t, state, Journal{
					Phase: PhaseSent, Epoch: 8, SentAt: now, RefreshFingerprint: refreshFP,
				})
			},
			wantOK: false, wantState: StateRegressed, wantPhase: JournalPhaseSent,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := filepath.Join(dir, "auth.json")
			state := filepath.Join(dir, "state")
			c.setup(t, auth, state)

			h := ReadHealth(auth, state, now)
			if h.OK != c.wantOK {
				t.Fatalf("OK = %v, want %v: %+v", h.OK, c.wantOK, h)
			}
			if h.State != c.wantState || h.Reason != c.wantReason || h.JournalPhase != c.wantPhase {
				t.Fatalf("health = %+v, want state=%q reason=%q phase=%q", h, c.wantState, c.wantReason, c.wantPhase)
			}
			if !h.CheckedAt.Equal(now) {
				t.Fatalf("CheckedAt = %s, want %s", h.CheckedAt, now)
			}

			// Health reports the same snapshot fields status does whenever a
			// snapshot was taken; only the readiness decision is health-specific.
			snap := ReadStatus(auth, state, now)
			if h.State != snap.State || h.Reason != snap.Reason || h.JournalPhase != snap.JournalPhase {
				t.Fatalf("health snapshot fields %s/%s/%s differ from ReadStatus %s/%s/%s",
					h.State, h.Reason, h.JournalPhase, snap.State, snap.Reason, snap.JournalPhase)
			}
		})
	}
}

func TestReadHealthWhileOwnLockHeld(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
	state := filepath.Join(dir, "state")
	writeStatusWitness(t, state, 7, Fingerprint("refresh"))

	var during HealthSnapshot
	err := WithAuthLock(auth, 0, func() error {
		during = ReadHealth(auth, state, now)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !during.OK {
		t.Fatalf("health while own lock held = %+v, want OK true for an unexpired token", during)
	}
	if during.State != StateUnknown || during.Reason != ReasonStateChanging || during.JournalPhase != JournalPhaseUnknown {
		t.Fatalf("health while own lock held = %+v, want UNKNOWN state_changing/unknown", during)
	}
}

func TestReadHealthWhileLockHeldWithoutUnexpiredToken(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh")

	cases := []struct {
		name  string
		setup func(t *testing.T, dir, auth, state string)
	}{
		{
			name: "expired token cannot be confirmed servable",
			setup: func(t *testing.T, dir, auth, state string) {
				writeAuth(t, dir, "access", "refresh", now.Add(-time.Minute), 7)
				writeStatusWitness(t, state, 7, refreshFP)
			},
		},
		{
			name: "quarantined unexpired token is not servable",
			setup: func(t *testing.T, dir, auth, state string) {
				writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				writeStatusQuarantine(t, state, Quarantine{
					RefreshFingerprint: refreshFP, Epoch: 7, EpochSet: true, Reason: "terminal_refusal",
				})
			},
		},
		{
			name: "unreadable authority is not servable",
			setup: func(t *testing.T, dir, auth, state string) {
				if err := os.WriteFile(auth, []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "unreadable quarantine is not servable",
			setup: func(t *testing.T, dir, auth, state string) {
				writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
				writeStatusWitness(t, state, 7, refreshFP)
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(QuarantinePath(state), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := filepath.Join(dir, "auth.json")
			state := filepath.Join(dir, "state")
			c.setup(t, dir, auth, state)

			var during HealthSnapshot
			err := WithAuthLock(auth, 0, func() error {
				during = ReadHealth(auth, state, now)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if during.OK {
				t.Fatalf("health while lock held = %+v, want OK false (cannot confirm an unexpired token)", during)
			}
			if during.State != StateUnknown || during.Reason != ReasonStateChanging {
				t.Fatalf("health while lock held = %+v, want UNKNOWN state_changing", during)
			}
		})
	}
}

func TestReadHealthNeverCreatesOrWritesAuthLock(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access-secret", "refresh-secret", now.Add(time.Hour), 7)
	state := filepath.Join(dir, "state")
	writeStatusWitness(t, state, 7, Fingerprint("refresh-secret"))
	lockPath := AuthLockPath(auth)

	before := snapshotTree(t, dir)
	h := ReadHealth(auth, state, now)
	if !h.OK {
		t.Fatalf("health = %+v, want OK true", h)
	}
	after := snapshotTree(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("ReadHealth changed the tree (including creating auth.lock):\nbefore: %v\nafter: %v", before, after)
	}
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("auth.lock exists after ReadHealth, want it never created (err=%v)", err)
	}

	// An existing auth.lock is opened read-only for the shared flock and must
	// come back byte-identical and at the same inode.
	if err := os.WriteFile(lockPath, []byte("sentinel-lock-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockBefore, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	before = snapshotTree(t, dir)
	h = ReadHealth(auth, state, now)
	if !h.OK {
		t.Fatalf("health with existing lock = %+v, want OK true", h)
	}
	after = snapshotTree(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("ReadHealth changed the tree with an existing lock:\nbefore: %v\nafter: %v", before, after)
	}
	lockAfter, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(lockBefore, lockAfter) != true {
		t.Fatal("ReadHealth replaced the existing auth.lock inode")
	}
}

func TestReadHealthDuringOwnTickerLockCreatesNoExtraFiles(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access", "refresh", now.Add(5*time.Minute), 7)
	state := filepath.Join(dir, "state")
	writeStatusWitness(t, state, 7, Fingerprint("refresh"))
	// The lock exists because the writer created it before touching state.
	lock, err := acquireLock(AuthLockPath(auth), 0)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, dir)
	h := ReadHealth(auth, state, now)
	after := snapshotTree(t, dir)
	if !h.OK || h.State != StateUnknown || h.Reason != ReasonStateChanging {
		lock.release()
		t.Fatalf("health while lock held = %+v, want OK true UNKNOWN state_changing", h)
	}
	if !reflect.DeepEqual(before, after) {
		lock.release()
		t.Fatalf("ReadHealth changed files during a held lock:\nbefore: %v\nafter: %v", before, after)
	}
	if err := lock.release(); err != nil {
		t.Fatal(err)
	}
}

func TestReadHealthUnreadableLockFailsClosed(t *testing.T) {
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

	h := ReadHealth(auth, state, now)
	if h.OK {
		t.Fatalf("health with unreadable lock = %+v, want OK false", h)
	}
	if h.State != StateUnknown || h.Reason != ReasonLockUnverifiable {
		t.Fatalf("health with unreadable lock = %+v, want UNKNOWN lock_unverifiable", h)
	}
}

func TestReadHealthDoesNotMutateAndLeaksNoSecrets(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access-secret", "refresh-secret", now.Add(time.Hour), 7)
	state := filepath.Join(dir, "state")
	writeStatusWitness(t, state, 7, Fingerprint("refresh-secret"))
	writeStatusJournal(t, state, Journal{
		Phase: PhaseSent, Epoch: 7, SentAt: now, RefreshFingerprint: Fingerprint("refresh-secret"),
	})

	before := snapshotTree(t, dir)
	first := ReadHealth(auth, state, now)
	second := ReadHealth(auth, state, now)
	after := snapshotTree(t, dir)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("two health reads at the same injected time differ:\n%+v\n%+v", first, second)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("ReadHealth changed files on disk:\nbefore: %v\nafter: %v", before, after)
	}

	data, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"access-secret", "refresh-secret", Fingerprint("refresh-secret")} {
		if strings.Contains(string(data), secret) {
			t.Errorf("health JSON leaked %q: %s", secret, data)
		}
	}

	typ := reflect.TypeOf(HealthSnapshot{})
	bytesType := reflect.TypeOf([]byte{})
	stringType := reflect.TypeOf("")
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type == bytesType || (f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8) {
			t.Errorf("field %s has a []byte type: health may not carry bodies or headers", f.Name)
		}
		if f.Type == stringType {
			t.Errorf("field %s is an arbitrary string: use a closed enum, bool or timestamp", f.Name)
		}
	}
}
