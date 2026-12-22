package cred

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeStatusWitness(t *testing.T, stateDir string, epoch int64, fingerprint string) {
	t.Helper()
	writeStatusWitnessAt(t, stateDir, epoch, fingerprint, "test-"+fingerprint)
}

func writeStatusWitnessChainless(t *testing.T, stateDir string, epoch int64, fingerprint string) {
	t.Helper()
	writeStatusWitnessAt(t, stateDir, epoch, fingerprint, "")
}

func writeStatusWitnessAt(t *testing.T, stateDir string, epoch int64, fingerprint, chainID string) {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The normal fixture witness vouches for the test authority's chain
	// (writeAuth sets credential_chain to "test-"+Fingerprint(refresh)).
	data, err := json.Marshal(highWater{Epoch: epoch, Fingerprint: fingerprint, ChainID: chainID})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WitnessPath(stateDir), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeStatusQuarantine(t *testing.T, stateDir string, q Quarantine) {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(QuarantinePath(stateDir), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeStatusJournal(t *testing.T, stateDir string, j Journal) {
	t.Helper()
	if err := WriteJournal(JournalPath(stateDir), j); err != nil {
		t.Fatal(err)
	}
}

func TestReadStatusDerivesAllSixStates(t *testing.T) {
	now := testNow()
	future := now.Add(42*time.Minute + 18*time.Second)
	refreshFP := Fingerprint("refresh-secret")

	cases := []struct {
		name        string
		setup       func(t *testing.T, dir, auth, state string)
		wantState   StatusState
		wantReason  StatusReason
		wantPhase   JournalPhase
		wantJStatus int
		wantWitness Presence
		wantWEpoch  int64
		wantExpires time.Time
	}{
		{
			name:        "OK",
			wantState:   StateOK,
			wantPhase:   JournalPhaseNone,
			wantWitness: PresencePresent,
			wantWEpoch:  7,
			wantExpires: future,
		},
		{
			name: "EXPIRING",
			setup: func(t *testing.T, dir, auth, state string) {
				writeAuth(t, dir, "access-secret", "refresh-secret", now.Add(5*time.Minute), 7)
			},
			wantState:   StateExpiring,
			wantPhase:   JournalPhaseNone,
			wantWitness: PresencePresent,
			wantWEpoch:  7,
			wantExpires: now.Add(5 * time.Minute),
		},
		{
			name: "UNKNOWN",
			setup: func(t *testing.T, dir, auth, state string) {
				writeStatusJournal(t, state, Journal{
					Phase:              PhaseSent,
					Epoch:              7,
					SentAt:             now,
					RefreshFingerprint: refreshFP,
				})
			},
			wantState:   StateUnknown,
			wantReason:  ReasonJournalSent,
			wantPhase:   JournalPhaseSent,
			wantWitness: PresencePresent,
			wantWEpoch:  7,
			wantExpires: future,
		},
		{
			name: "QUARANTINED",
			setup: func(t *testing.T, dir, auth, state string) {
				writeStatusQuarantine(t, state, Quarantine{
					RefreshFingerprint: refreshFP,
					Epoch:              7,
					EpochSet:           true,
					Reason:             "terminal_refusal",
					QuarantinedAt:      now.Format(time.RFC3339),
				})
			},
			wantState:   StateQuarantined,
			wantPhase:   JournalPhaseNone,
			wantWitness: PresencePresent,
			wantWEpoch:  7,
			wantExpires: future,
		},
		{
			name: "REGRESSED",
			setup: func(t *testing.T, dir, auth, state string) {
				writeStatusWitness(t, state, 8, refreshFP)
			},
			wantState:   StateRegressed,
			wantPhase:   JournalPhaseNone,
			wantWitness: PresencePresent,
			wantWEpoch:  8,
			wantExpires: future,
		},
		{
			name: "CHALLENGE",
			setup: func(t *testing.T, dir, auth, state string) {
				writeStatusJournal(t, state, Journal{
					Phase:              PhaseAnswered,
					Epoch:              7,
					SentAt:             now,
					AnsweredAt:         now,
					RefreshFingerprint: refreshFP,
					Status:             428,
				})
			},
			wantState:   StateChallenge,
			wantPhase:   JournalPhaseAnswered,
			wantJStatus: 428,
			wantWitness: PresencePresent,
			wantWEpoch:  7,
			wantExpires: future,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := writeAuth(t, dir, "access-secret", "refresh-secret", future, 7)
			state := filepath.Join(dir, "state")
			writeStatusWitness(t, state, 7, refreshFP)
			if tc.setup != nil {
				tc.setup(t, dir, auth, state)
			}

			snap := ReadStatus(auth, state, now)
			if snap.State != tc.wantState {
				t.Fatalf("State = %q, want %q (snapshot %+v)", snap.State, tc.wantState, snap)
			}
			if snap.Reason != tc.wantReason {
				t.Fatalf("Reason = %q, want %q", snap.Reason, tc.wantReason)
			}
			if snap.JournalPhase != tc.wantPhase {
				t.Fatalf("JournalPhase = %q, want %q", snap.JournalPhase, tc.wantPhase)
			}
			if snap.JournalStatus != tc.wantJStatus {
				t.Fatalf("JournalStatus = %d, want %d", snap.JournalStatus, tc.wantJStatus)
			}
			if snap.Authority != PresencePresent || !snap.EpochSet || snap.Epoch != 7 {
				t.Fatalf("authority fields = %q epoch=%d set=%v, want present epoch 7", snap.Authority, snap.Epoch, snap.EpochSet)
			}
			if !snap.HasAccessToken || !snap.HasRefreshToken || !snap.ScopePresent || !snap.ScopeOK {
				t.Fatalf("credential flags = %+v, want both tokens and scope inference:invoke", snap)
			}
			if !snap.AccessExpiresAt.Equal(tc.wantExpires) {
				t.Fatalf("AccessExpiresAt = %s, want %s", snap.AccessExpiresAt, tc.wantExpires)
			}
			if snap.Witness != tc.wantWitness || snap.WitnessEpoch != tc.wantWEpoch {
				t.Fatalf("witness = %q epoch %d, want %q epoch %d", snap.Witness, snap.WitnessEpoch, tc.wantWitness, tc.wantWEpoch)
			}
			if !snap.CheckedAt.Equal(now.UTC()) {
				t.Fatalf("CheckedAt = %s, want %s", snap.CheckedAt, now.UTC())
			}
		})
	}
}

func TestStatusExpiringBoundary(t *testing.T) {
	now := testNow()
	for _, tc := range []struct {
		name      string
		remaining time.Duration
		want      StatusState
	}{
		{"ten minutes exactly is not expiring", 10 * time.Minute, StateOK},
		{"one second inside ten minutes expires", 10*time.Minute - time.Second, StateExpiring},
		{"nine minutes fifty-nine expires", 9*time.Minute + 59*time.Second, StateExpiring},
		{"one second outside ten minutes is ok", 10*time.Minute + time.Second, StateOK},
		{"expired counts as expiring", -time.Second, StateExpiring},
		{"expires now counts as expiring", 0, StateExpiring},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := writeAuth(t, dir, "access", "refresh", now.Add(tc.remaining), 1)
			snap := ReadStatus(auth, filepath.Join(dir, "state"), now)
			if snap.State != tc.want {
				t.Fatalf("remaining %s: State = %q, want %q", tc.remaining, snap.State, tc.want)
			}
		})
	}
}

func TestReadStatusUsesInjectedNow(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access", "refresh", now.Add(30*time.Minute), 1)
	state := filepath.Join(dir, "state")

	early := ReadStatus(auth, state, now)
	if early.State != StateOK || !early.CheckedAt.Equal(now) {
		t.Fatalf("at injected now: state=%q checked=%s, want OK at %s", early.State, early.CheckedAt, now)
	}
	late := ReadStatus(auth, state, now.Add(25*time.Minute))
	if late.State != StateExpiring || !late.CheckedAt.Equal(now.Add(25*time.Minute)) {
		t.Fatalf("25m later: state=%q checked=%s, want EXPIRING", late.State, late.CheckedAt)
	}
	real := ReadStatus(auth, state, time.Time{})
	if real.CheckedAt.IsZero() {
		t.Fatal("zero now did not fall back to the clock")
	}
}

func TestUnknownOutranksExpiring(t *testing.T) {
	now := testNow()
	fp := Fingerprint("refresh-secret")
	for _, tc := range []struct {
		name      string
		remaining time.Duration
		want      StatusState
	}{
		{"unexpired token far from expiry is still unknown", 42 * time.Minute, StateUnknown},
		{"token inside ten minutes is unknown not expiring", time.Minute, StateUnknown},
		{"expired token with sent journal is unknown not expiring", -time.Minute, StateUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(tc.remaining), 7)
			state := filepath.Join(dir, "state")
			writeStatusJournal(t, state, Journal{
				Phase:              PhaseSent,
				Epoch:              7,
				SentAt:             now,
				RefreshFingerprint: fp,
			})
			snap := ReadStatus(auth, state, now)
			if snap.State != tc.want || snap.Reason != ReasonJournalSent {
				t.Fatalf("State = %q reason %q, want %q journal_sent", snap.State, snap.Reason, tc.want)
			}
			if snap.JournalPhase != JournalPhaseSent {
				t.Fatalf("JournalPhase = %q, want sent", snap.JournalPhase)
			}
		})
	}
}

func TestJournalPhaseAndStaleOrSupersededJournals(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh-secret")
	look := func(t *testing.T, journal func(t *testing.T, state string)) StatusSnapshot {
		t.Helper()
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 7)
		state := filepath.Join(dir, "state")
		journal(t, state)
		return ReadStatus(auth, state, now)
	}

	t.Run("no journal", func(t *testing.T) {
		snap := look(t, func(t *testing.T, state string) {})
		if snap.JournalPhase != JournalPhaseNone || snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want none and OK", snap)
		}
	})

	t.Run("answered 200 is printed and does not make unknown", func(t *testing.T) {
		snap := look(t, func(t *testing.T, state string) {
			writeStatusJournal(t, state, Journal{
				Phase:              PhaseAnswered,
				Epoch:              7,
				SentAt:             now,
				AnsweredAt:         now,
				RefreshFingerprint: refreshFP,
				Status:             200,
				Body:               `{"access_token":"new-access"}`,
			})
		})
		if snap.JournalPhase != JournalPhaseAnswered || snap.JournalStatus != 200 || snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want answered 200 and OK", snap)
		}
	})

	t.Run("sent journal for another chain is printed but ignored", func(t *testing.T) {
		snap := look(t, func(t *testing.T, state string) {
			writeStatusJournal(t, state, Journal{
				Phase:              PhaseSent,
				Epoch:              7,
				SentAt:             now,
				RefreshFingerprint: Fingerprint("other-refresh"),
			})
		})
		if snap.JournalPhase != JournalPhaseSent || snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want journal sent printed, state OK", snap)
		}
	})

	t.Run("sent journal superseded by a later authority epoch is ignored", func(t *testing.T) {
		snap := look(t, func(t *testing.T, state string) {
			writeStatusJournal(t, state, Journal{
				Phase:              PhaseSent,
				Epoch:              6,
				SentAt:             now,
				RefreshFingerprint: refreshFP,
			})
		})
		if snap.JournalPhase != JournalPhaseSent || snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want journal sent printed, state OK", snap)
		}
	})

	t.Run("sent journal ahead of authority is regressed", func(t *testing.T) {
		snap := look(t, func(t *testing.T, state string) {
			writeStatusJournal(t, state, Journal{
				Phase:              PhaseSent,
				Epoch:              8,
				SentAt:             now,
				RefreshFingerprint: refreshFP,
			})
		})
		if snap.JournalPhase != JournalPhaseSent || snap.State != StateRegressed {
			t.Fatalf("snapshot = %+v, want journal sent printed, state REGRESSED", snap)
		}
	})

	t.Run("corrupt journal is unknown", func(t *testing.T) {
		snap := look(t, func(t *testing.T, state string) {
			if err := os.MkdirAll(state, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(JournalPath(state), []byte("not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		if snap.JournalPhase != JournalPhaseCorrupt || snap.State != StateUnknown || snap.Reason != ReasonJournalCorrupt {
			t.Fatalf("snapshot = %+v, want corrupt journal -> UNKNOWN", snap)
		}
	})
}

func TestChallengeFromDurableAnsweredChallengeJournal(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh-secret")
	makeSnap := func(t *testing.T, j Journal) StatusSnapshot {
		t.Helper()
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 7)
		state := filepath.Join(dir, "state")
		writeStatusJournal(t, state, j)
		return ReadStatus(auth, state, now)
	}
	answered := func(epoch int64, status int, fp string) Journal {
		return Journal{
			Phase:              PhaseAnswered,
			Epoch:              epoch,
			SentAt:             now,
			AnsweredAt:         now,
			RefreshFingerprint: fp,
			Status:             status,
		}
	}

	snap := makeSnap(t, answered(7, 428, refreshFP))
	if snap.State != StateChallenge || snap.JournalPhase != JournalPhaseAnswered || snap.JournalStatus != 428 {
		t.Fatalf("snapshot = %+v, want CHALLENGE with answered 428", snap)
	}
	// #65 classifies a challenge_required error code at any non-5xx status as
	// ErrChallenge and keeps the journal; status must agree with the refresher
	// or it calls healthy what Refresh and Replay refuse forever.
	codeChallenge := answered(7, 400, refreshFP)
	codeChallenge.Body = `{"error":"challenge_required"}`
	snap = makeSnap(t, codeChallenge)
	if snap.State != StateChallenge || snap.JournalStatus != 400 {
		t.Fatalf("snapshot = %+v, want CHALLENGE for challenge_required at status 400", snap)
	}
	// An edge-mitigated 428 spent nothing and the refresher treats it as
	// retryable rather than a durable challenge.
	edge428 := answered(7, 428, refreshFP)
	edge428.Mitigated = "challenge"
	snap = makeSnap(t, edge428)
	if snap.State != StateOK {
		t.Fatalf("edge-mitigated 428: State = %q, want OK (retryable, not CHALLENGE)", snap.State)
	}
	snap = makeSnap(t, answered(6, 428, refreshFP))
	if snap.State != StateOK {
		t.Fatalf("superseded 428 journal: State = %q, want OK", snap.State)
	}
	staleOther := answered(7, 428, Fingerprint("other-refresh"))
	snap = makeSnap(t, staleOther)
	if snap.State != StateOK {
		t.Fatalf("stale 428 journal for another chain: State = %q, want OK", snap.State)
	}
	valid200 := answered(7, 200, refreshFP)
	valid200.Body = `{"access_token":"new-access"}`
	snap = makeSnap(t, valid200)
	if snap.State != StateOK {
		t.Fatalf("answered 200 with a valid body: State = %q, want OK", snap.State)
	}
}

// TestPossiblySpentAnsweredJournalIsUnknown: a matching answered 5xx or
// unrecognised non-2xx journal is the durable possibly-spent state, so status
// reports UNKNOWN with its own reason and exit 2 rather than OK/EXPIRING. Edge
// answers that spent nothing, and stale or superseded journals, stay healthy.
func TestPossiblySpentAnsweredJournalIsUnknown(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh-secret")
	answered := func(epoch int64, status int, mitigated, body, fp string) Journal {
		return Journal{
			Phase:              PhaseAnswered,
			Epoch:              epoch,
			SentAt:             now,
			AnsweredAt:         now,
			RefreshFingerprint: fp,
			Status:             status,
			Mitigated:          mitigated,
			Body:               body,
		}
	}
	snapFor := func(t *testing.T, j Journal) StatusSnapshot {
		t.Helper()
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 7)
		state := filepath.Join(dir, "state")
		writeStatusJournal(t, state, j)
		return ReadStatus(auth, state, now)
	}

	for name, j := range map[string]Journal{
		"server error":          answered(7, 500, "", `{}`, refreshFP),
		"unrecognised 404":      answered(7, 404, "", `<html>not found</html>`, refreshFP),
		"500 challenge body":    answered(7, 500, "", `{"error":"challenge_required"}`, refreshFP),
		"unrecognised 429 body": answered(7, 429, "", `{"error":"mystery"}`, refreshFP),
	} {
		t.Run(name, func(t *testing.T) {
			snap := snapFor(t, j)
			if snap.State != StateUnknown || snap.Reason != ReasonJournalPossiblySpent {
				t.Fatalf("snapshot = %+v, want UNKNOWN journal_possibly_spent", snap)
			}
			if snap.JournalPhase != JournalPhaseAnswered || snap.JournalStatus != j.Status {
				t.Fatalf("journal phase/status = %q/%d, want answered/%d", snap.JournalPhase, snap.JournalStatus, j.Status)
			}
		})
	}

	for name, j := range map[string]Journal{
		"edge-mitigated 403": answered(7, 403, "challenge", "", refreshFP),
		"edge-mitigated 429": answered(7, 429, "challenge", "", refreshFP),
		"superseded epoch":   answered(6, 500, "", `{}`, refreshFP),
		"stale fingerprint":  answered(7, 500, "", `{}`, Fingerprint("other-refresh")),
	} {
		t.Run(name, func(t *testing.T) {
			snap := snapFor(t, j)
			if snap.State != StateOK {
				t.Fatalf("snapshot = %+v, want OK for a journal that does not block refresh", snap)
			}
			if snap.JournalPhase != JournalPhaseAnswered || snap.JournalStatus != j.Status {
				t.Fatalf("journal phase/status = %q/%d, want answered/%d still printed", snap.JournalPhase, snap.JournalStatus, j.Status)
			}
		})
	}
}

func TestChainUnvouchedIsUnknownUntilValidatedRepairJournal(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh-secret")
	chain := testChainID("refresh-secret")

	t.Run("legacy login witness cannot vouch", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 2)
		state := filepath.Join(dir, "state")
		writeStatusWitnessChainless(t, state, 2, refreshFP) // chainless witness, current fingerprint
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonChainUnvouched {
			t.Fatalf("snapshot = %+v, want UNKNOWN chain_unvouched", snap)
		}
	})

	t.Run("different non-empty witness chain cannot vouch", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 2)
		state := filepath.Join(dir, "state")
		writeStatusWitnessAt(t, state, 2, refreshFP, "chain-other")
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonChainUnvouched {
			t.Fatalf("snapshot = %+v, want UNKNOWN chain_unvouched", snap)
		}
	})

	t.Run("mismatched non-empty witness chain blocks the repair journal", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 2)
		state := filepath.Join(dir, "state")
		writeStatusWitnessAt(t, state, 1, refreshFP, "chain-other")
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
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonChainUnvouched {
			t.Fatalf("snapshot = %+v, want UNKNOWN chain_unvouched (a non-empty witness chain must match exactly)", snap)
		}
	})

	t.Run("validated partial-apply journal vouches for the chain", func(t *testing.T) {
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
		snap := ReadStatus(auth, state, now)
		if snap.State != StateOK || snap.Reason != ReasonNone {
			t.Fatalf("snapshot = %+v, want OK for validated partial-apply repair journal", snap)
		}
	})

	t.Run("repair journal with a different witness fingerprint does not vouch", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 2)
		state := filepath.Join(dir, "state")
		writeStatusWitnessChainless(t, state, 1, Fingerprint("other-refresh"))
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
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonChainUnvouched {
			t.Fatalf("snapshot = %+v, want UNKNOWN chain_unvouched (witness fingerprint must match the repair journal)", snap)
		}
	})

	t.Run("validated journal for another chain does not vouch", func(t *testing.T) {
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
			ChainID:            "chain-other",
		})
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonChainUnvouched {
			t.Fatalf("snapshot = %+v, want UNKNOWN chain_unvouched", snap)
		}
	})
}

func TestStatusValidatesUnapplied200Journal(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh-secret")
	makeSnap := func(t *testing.T, j Journal) StatusSnapshot {
		t.Helper()
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), 7)
		state := filepath.Join(dir, "state")
		writeStatusWitness(t, state, 7, refreshFP)
		writeStatusJournal(t, state, j)
		return ReadStatus(auth, state, now)
	}
	answered := func(epoch int64, body string) Journal {
		return Journal{
			Phase:              PhaseAnswered,
			Epoch:              epoch,
			SentAt:             now,
			AnsweredAt:         now,
			RefreshFingerprint: refreshFP,
			Status:             200,
			Body:               body,
		}
	}

	for name, body := range map[string]string{
		"empty object":   `{}`,
		"no access":      `{"refresh_token":"new-refresh"}`,
		"not json":       `<html>ok</html>`,
		"truncated json": `{"access_token":`,
	} {
		t.Run(name, func(t *testing.T) {
			snap := makeSnap(t, answered(7, body))
			if snap.State != StateUnknown || snap.Reason != ReasonJournalUnreplayable {
				t.Fatalf("snapshot = %+v, want UNKNOWN journal_unreplayable", snap)
			}
			if snap.JournalPhase != JournalPhaseAnswered || snap.JournalStatus != 200 {
				t.Fatalf("journal phase/status = %q/%d, want answered/200", snap.JournalPhase, snap.JournalStatus)
			}
		})
	}

	t.Run("valid unapplied 200 stays healthy", func(t *testing.T) {
		snap := makeSnap(t, answered(7, `{"access_token":"new-access"}`))
		if snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want OK", snap)
		}
	})

	t.Run("superseded 200 ignores its body", func(t *testing.T) {
		snap := makeSnap(t, answered(6, `{}`))
		if snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want OK for a journal the authority superseded", snap)
		}
	})

	t.Run("stale other-chain 200 ignores its body", func(t *testing.T) {
		j := answered(7, `{}`)
		j.RefreshFingerprint = Fingerprint("other-refresh")
		snap := makeSnap(t, j)
		if snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want OK for another chain's journal", snap)
		}
	})

	t.Run("exhausted epoch journal is unreplayable", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh-secret", now.Add(time.Hour), math.MaxInt64)
		state := filepath.Join(dir, "state")
		writeStatusWitness(t, state, math.MaxInt64, refreshFP)
		j := answered(math.MaxInt64, `{"access_token":"new-access"}`)
		writeStatusJournal(t, state, j)
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonJournalUnreplayable {
			t.Fatalf("snapshot = %+v, want UNKNOWN journal_unreplayable for max epoch", snap)
		}
	})
}

func TestRegressedFromWitnessAndEpochlessRestore(t *testing.T) {
	now := testNow()
	expires := now.Add(time.Hour)

	t.Run("witness ahead of authority", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh", expires, 7)
		state := filepath.Join(dir, "state")
		writeStatusWitness(t, state, 8, Fingerprint("refresh"))
		snap := ReadStatus(auth, state, now)
		if snap.State != StateRegressed || snap.Witness != PresencePresent || snap.WitnessEpoch != 8 {
			t.Fatalf("snapshot = %+v, want REGRESSED with witness epoch 8", snap)
		}
	})

	t.Run("epochless authority carrying the witnessed chain", func(t *testing.T) {
		dir := t.TempDir()
		if err := writeAuthNoEpoch(t, dir, "access", "refresh", expires); err != nil {
			t.Fatal(err)
		}
		auth := filepath.Join(dir, "auth.json")
		state := filepath.Join(dir, "state")
		writeStatusWitness(t, state, 5, Fingerprint("refresh"))
		snap := ReadStatus(auth, state, now)
		if snap.State != StateRegressed || snap.EpochSet {
			t.Fatalf("snapshot = %+v, want REGRESSED with epoch unset", snap)
		}
	})

	t.Run("epochless authority for another chain is a fresh login", func(t *testing.T) {
		dir := t.TempDir()
		if err := writeAuthNoEpoch(t, dir, "access", "fresh-refresh", expires); err != nil {
			t.Fatal(err)
		}
		auth := filepath.Join(dir, "auth.json")
		state := filepath.Join(dir, "state")
		writeStatusWitness(t, state, 5, Fingerprint("old-refresh"))
		snap := ReadStatus(auth, state, now)
		if snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want OK for a new chain under an older witness", snap)
		}
	})

	t.Run("authority ahead of witness is healthy", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh", expires, 9)
		state := filepath.Join(dir, "state")
		writeStatusWitness(t, state, 8, Fingerprint("refresh"))
		snap := ReadStatus(auth, state, now)
		if snap.State != StateOK {
			t.Fatalf("snapshot = %+v, want OK when authority is ahead of the witness", snap)
		}
	})

	t.Run("unreadable witness is unknown, not absent", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh", expires, 7)
		state := filepath.Join(dir, "state")
		if err := os.MkdirAll(WitnessPath(state), 0o700); err != nil {
			t.Fatal(err)
		}
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonWitnessUnreadable || snap.Witness != PresenceUnreadable {
			t.Fatalf("snapshot = %+v, want UNKNOWN witness_unreadable", snap)
		}
	})
}

func TestTerminalAnsweredJournalWithoutQuarantineIsQuarantined(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
	state := filepath.Join(dir, "state")
	writeStatusJournal(t, state, Journal{
		Phase:              PhaseAnswered,
		Epoch:              7,
		SentAt:             now,
		AnsweredAt:         now,
		RefreshFingerprint: Fingerprint("refresh"),
		Status:             401,
		Body:               `{"error":"invalid_grant"}`,
	})
	snap := ReadStatus(auth, state, now)
	if snap.State != StateQuarantined {
		t.Fatalf("snapshot = %+v, want QUARANTINED for a terminal answered journal without a quarantine record", snap)
	}
}

func TestStatusScopeAndTokenFlags(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
	raw, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), `"scope": "inference:invoke"`, `"scope": "other:scope"`, 1)
	if changed == string(raw) {
		t.Fatal("writeAuth scope shape changed; test needs updating")
	}
	if err := os.WriteFile(auth, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := ReadStatus(auth, filepath.Join(dir, "state"), now)
	if !snap.ScopePresent || snap.ScopeOK {
		t.Fatalf("ScopePresent=%v ScopeOK=%v, want present and not OK for other:scope", snap.ScopePresent, snap.ScopeOK)
	}
	if !snap.HasAccessToken || !snap.HasRefreshToken {
		t.Fatalf("token flags = %v/%v, want both true", snap.HasAccessToken, snap.HasRefreshToken)
	}
}

func TestDueUsesStrictTenMinuteBoundary(t *testing.T) {
	now := testNow()
	r := &Refresher{Now: testNow}
	c := Credential{ExpiresAt: now.Add(refreshMargin)}
	if r.due(c) {
		t.Fatal("a credential with exactly ten minutes left is not due")
	}
	c.ExpiresAt = now.Add(refreshMargin - time.Nanosecond)
	if !r.due(c) {
		t.Fatal("a credential inside ten minutes must be due")
	}
}

func TestQuarantinedFromMatchingQuarantine(t *testing.T) {
	now := testNow()
	refreshFP := Fingerprint("refresh")

	t.Run("matching chain is quarantined even with a sent journal", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
		state := filepath.Join(dir, "state")
		writeStatusQuarantine(t, state, Quarantine{
			RefreshFingerprint: refreshFP,
			Epoch:              7,
			EpochSet:           true,
			Reason:             "terminal_refusal",
			QuarantinedAt:      now.Format(time.RFC3339),
		})
		writeStatusJournal(t, state, Journal{
			Phase:              PhaseSent,
			Epoch:              7,
			SentAt:             now,
			RefreshFingerprint: refreshFP,
		})
		snap := ReadStatus(auth, state, now)
		if snap.State != StateQuarantined {
			t.Fatalf("State = %q, want QUARANTINED", snap.State)
		}
	})

	t.Run("quarantine for another chain is stale", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
		state := filepath.Join(dir, "state")
		writeStatusQuarantine(t, state, Quarantine{
			RefreshFingerprint: Fingerprint("other-refresh"),
			Epoch:              7,
			EpochSet:           true,
			Reason:             "terminal_refusal",
		})
		snap := ReadStatus(auth, state, now)
		if snap.State != StateOK {
			t.Fatalf("State = %q, want OK", snap.State)
		}
	})

	t.Run("unreadable quarantine is unknown", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "access", "refresh", now.Add(time.Hour), 7)
		state := filepath.Join(dir, "state")
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(QuarantinePath(state), []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		snap := ReadStatus(auth, state, now)
		if snap.State != StateUnknown || snap.Reason != ReasonQuarantineUnreadable {
			t.Fatalf("snapshot = %+v, want UNKNOWN quarantine_unreadable", snap)
		}
	})
}

func TestAbsentAndUnreadableAuthorityAreUnknown(t *testing.T) {
	now := testNow()

	t.Run("absent", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.json")
		snap := ReadStatus(auth, filepath.Join(dir, "state"), now)
		if snap.State != StateUnknown || snap.Reason != ReasonAuthorityAbsent || snap.Authority != PresenceAbsent {
			t.Fatalf("snapshot = %+v, want UNKNOWN authority_absent", snap)
		}
		if snap.HasAccessToken || snap.HasRefreshToken || snap.EpochSet || !snap.AccessExpiresAt.IsZero() {
			t.Fatalf("absent authority carried credential fields: %+v", snap)
		}
	})

	t.Run("unparseable is unreadable, not absent", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.json")
		if err := os.WriteFile(auth, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		snap := ReadStatus(auth, filepath.Join(dir, "state"), now)
		if snap.State != StateUnknown || snap.Reason != ReasonAuthorityUnreadable || snap.Authority != PresenceUnreadable {
			t.Fatalf("snapshot = %+v, want UNKNOWN authority_unreadable", snap)
		}
	})
}

func TestStatusSnapshotHasNoRawStringsOrBytes(t *testing.T) {
	typ := reflect.TypeOf(StatusSnapshot{})
	stringType := reflect.TypeOf("")
	bytesType := reflect.TypeOf([]byte{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type == bytesType || (f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8) {
			t.Errorf("field %s has a []byte type: the snapshot may not carry bodies or headers", f.Name)
		}
		if f.Type == stringType {
			t.Errorf("field %s is an arbitrary string: use an enum, count, duration or timestamp", f.Name)
		}
	}

	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access-secret", "refresh-secret", now.Add(time.Hour), 7)
	snap := ReadStatus(auth, filepath.Join(dir, "state"), now)
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"access-secret", "refresh-secret", Fingerprint("refresh-secret")} {
		if strings.Contains(string(data), secret) {
			t.Errorf("snapshot JSON leaked %q: %s", secret, data)
		}
	}
}

func TestReadStatusDoesNotMutateAndIsDeterministic(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	auth := writeAuth(t, dir, "access-secret", "refresh-secret", now.Add(time.Hour), 7)
	state := filepath.Join(dir, "state")
	writeStatusWitness(t, state, 7, Fingerprint("refresh-secret"))
	writeStatusJournal(t, state, Journal{
		Phase:              PhaseAnswered,
		Epoch:              7,
		SentAt:             now,
		AnsweredAt:         now,
		RefreshFingerprint: Fingerprint("refresh-secret"),
		Status:             428,
	})
	writeStatusQuarantine(t, state, Quarantine{
		RefreshFingerprint: Fingerprint("other"),
		Epoch:              1,
		EpochSet:           true,
		Reason:             "terminal_refusal",
	})

	before := snapshotTree(t, dir)
	first := ReadStatus(auth, state, now)
	second := ReadStatus(auth, state, now)
	after := snapshotTree(t, dir)

	if !reflect.DeepEqual(first, second) {
		t.Fatalf("two snapshots at the same injected time differ:\n%+v\n%+v", first, second)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("ReadStatus changed the files on disk:\nbefore: %v\nafter: %v", before, after)
	}
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel] = "<dir>"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
