// The read-only status snapshot.
//
// Every status surface renders this one value. It reads the authority, the
// refresh journal, the high-water witness and the quarantine, and nothing else:
// it never refreshes or writes, and never names the token endpoint. To keep the
// authority and witness from different generations from being read together
// mid-login, it takes a non-blocking shared flock on the existing auth.lock
// when present; it never creates or writes that file. The struct carries enums,
// counts, booleans, timestamps and durations, never a token, body, header,
// fingerprint or other arbitrary string, so a UI string cannot leak credential
// material by accident.
package cred

import (
	"errors"
	"math"
	"time"
)

// StatusState is the six-state vocabulary from docs/plan/UI.md.
type StatusState string

const (
	StateOK          StatusState = "OK"
	StateExpiring    StatusState = "EXPIRING"
	StateUnknown     StatusState = "UNKNOWN"
	StateQuarantined StatusState = "QUARANTINED"
	StateRegressed   StatusState = "REGRESSED"
	StateChallenge   StatusState = "CHALLENGE"
)

// StatusReason refines UNKNOWN for the operator: the state word alone cannot
// say whether the journal is unanswered, the authority is absent, one of the
// state files is unreadable, or the snapshot could not be read as one stable
// generation.
type StatusReason string

const (
	ReasonNone                 StatusReason = ""
	ReasonJournalSent          StatusReason = "journal_sent"
	ReasonJournalPossiblySpent StatusReason = "journal_possibly_spent"
	ReasonChainUnvouched       StatusReason = "chain_unvouched"
	ReasonJournalCorrupt       StatusReason = "journal_corrupt"
	ReasonJournalUnreplayable  StatusReason = "journal_unreplayable"
	ReasonAuthorityAbsent      StatusReason = "authority_absent"
	ReasonAuthorityUnreadable  StatusReason = "authority_unreadable"
	ReasonWitnessUnreadable    StatusReason = "witness_unreadable"
	ReasonQuarantineUnreadable StatusReason = "quarantine_unreadable"
	ReasonStateChanging        StatusReason = "state_changing"
	ReasonLockUnverifiable     StatusReason = "lock_unverifiable"
)

// Presence is whether a state file was read, absent, unreadable, or not read
// because the snapshot could not establish a stable generation. Unknown is not
// empty: unreadable and unknown are distinct from absent and map to UNKNOWN.
type Presence string

const (
	PresencePresent    Presence = "present"
	PresenceAbsent     Presence = "absent"
	PresenceUnreadable Presence = "unreadable"
	PresenceUnknown    Presence = "unknown"
)

// JournalPhase is the journal's on-disk phase plus the read outcomes a
// read-only surface must not collapse into "none": corrupt, unread (the
// snapshot was not taken) and absent.
type JournalPhase string

const (
	JournalPhaseNone     JournalPhase = "none"
	JournalPhaseSent     JournalPhase = "sent"
	JournalPhaseAnswered JournalPhase = "answered"
	JournalPhaseCorrupt  JournalPhase = "corrupt"
	JournalPhaseUnknown  JournalPhase = "unknown"
)

// StatusSnapshot is the one read-only value every status surface renders.
// It has no []byte and no arbitrary-string field; every string field is a
// closed-set enum.
type StatusSnapshot struct {
	State     StatusState  `json:"state"`
	Reason    StatusReason `json:"reason,omitempty"`
	Authority Presence     `json:"authority"`

	Epoch           int64 `json:"epoch"`
	EpochSet        bool  `json:"epoch_set"`
	HasAccessToken  bool  `json:"has_access_token"`
	HasRefreshToken bool  `json:"has_refresh_token"`
	ScopePresent    bool  `json:"scope_present"`
	ScopeOK         bool  `json:"scope_ok"`

	AccessExpiresAt time.Time `json:"access_expires_at,omitzero"`

	JournalPhase  JournalPhase `json:"journal_phase"`
	JournalStatus int          `json:"journal_status,omitempty"`

	Witness      Presence `json:"witness"`
	WitnessEpoch int64    `json:"witness_epoch"`

	CheckedAt time.Time `json:"checked_at"`
}

// ReadStatus builds the snapshot from disk without mutating it. now is the
// clock the expiry comparison uses; zero means time.Now().UTC().
//
// The precedence mirrors the refresher's checks, so status cannot call a state
// healthy that Refresh or Replay would refuse:
//
//	writer holds auth.lock or lock changed -> UNKNOWN state_changing (do not advise login)
//	lock unverifiable                     -> UNKNOWN lock_unverifiable
//	authority absent/unreadable           -> UNKNOWN
//	witness unreadable                    -> UNKNOWN
//	witness ahead of authority            -> REGRESSED (a restored snapshot)
//	witness cannot vouch for chain        -> UNKNOWN chain_unvouched (login needed)
//	quarantine unreadable                 -> UNKNOWN
//	quarantine for this chain             -> QUARANTINED
//	journal corrupt                       -> UNKNOWN
//	journal ahead of authority            -> REGRESSED
//	matching sent journal                 -> UNKNOWN (outranks EXPIRING)
//	matching answered non-200             -> classify: challenge -> CHALLENGE;
//	                                         terminal (quarantine write failed) -> QUARANTINED;
//	                                         possibly spent -> UNKNOWN journal_possibly_spent
//	matching unapplied answered 200       -> validate body; failure -> UNKNOWN journal_unreplayable
//	exp - now < 10m                       -> EXPIRING; else OK
//
// A journal for another refresh chain, or one the authority's later epoch has
// superseded, is still printed as the journal phase but does not set the state:
// the refresher would discard it rather than refuse.
//
// A stable snapshot requires the witness and authority to come from one writer
// generation. Login writes the authority, then the witness, then removes the
// quarantine, all while holding auth.lock exclusively. ReadStatus takes a
// non-blocking shared flock on that lock file when it exists; if a writer holds
// it, or the lock file appears while the read is in progress, it returns
// UNKNOWN state_changing instead of guessing and possibly advising a second
// login over a healthy new grant. It never creates auth.lock: if it is absent
// no writer has started, and checking it is still absent after the read catches
// a writer that started mid-read.
// statusAfterRead is a test seam for the narrow race where a writer creates
// auth.lock between the reads and the post-read check. Production leaves it a
// no-op; tests replace it to inject the appearance deterministically. Tests that
// swap it must not run in parallel: internal/cred tests are sequential.
var statusAfterRead = func() {}

func ReadStatus(authPath, stateDir string, now time.Time) StatusSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	lockPath := AuthLockPath(authPath)
	lock, err := acquireStatusReadLock(lockPath)
	if err != nil {
		if errors.Is(err, errStatusLockBusy) || errors.Is(err, errStatusLockChanged) {
			return unverifiedStatus(now, ReasonStateChanging)
		}
		return unverifiedStatus(now, ReasonLockUnverifiable)
	}
	defer lock.release()

	snap := readStatusLocked(authPath, stateDir, now)
	statusAfterRead()
	if !lock.stillValid(lockPath) {
		return unverifiedStatus(now, ReasonStateChanging)
	}
	return snap
}

// unverifiedStatus is the snapshot when no consistent generation could be
// established. It reports unknown presences rather than claiming absent files
// it did not read, and never recommends logging in.
func unverifiedStatus(now time.Time, reason StatusReason) StatusSnapshot {
	return StatusSnapshot{
		State:        StateUnknown,
		Reason:       reason,
		Authority:    PresenceUnknown,
		JournalPhase: JournalPhaseUnknown,
		Witness:      PresenceUnknown,
		CheckedAt:    now,
	}
}

func readStatusLocked(authPath, stateDir string, now time.Time) StatusSnapshot {
	snap := StatusSnapshot{
		State:        StateUnknown,
		Authority:    PresenceAbsent,
		JournalPhase: JournalPhaseNone,
		Witness:      PresenceAbsent,
		CheckedAt:    now,
	}

	j, journalOK, journalErr := ReadJournal(JournalPath(stateDir))
	switch {
	case journalErr != nil:
		snap.JournalPhase = JournalPhaseCorrupt
	case journalOK:
		if j.Phase == PhaseSent {
			snap.JournalPhase = JournalPhaseSent
		} else {
			snap.JournalPhase = JournalPhaseAnswered
			snap.JournalStatus = j.Status
		}
	}

	q, quarantineOK, quarantineErr := ReadQuarantine(stateDir)
	hw, witnessOK, witnessErr := readWitnessFile(stateDir)

	c, credErr := Read(authPath)
	switch {
	case credErr == nil:
		snap.Authority = PresencePresent
		snap.Epoch = c.Epoch
		snap.EpochSet = c.EpochSet
		snap.HasAccessToken = c.AccessToken != ""
		snap.HasRefreshToken = c.RefreshToken != ""
		snap.ScopePresent = c.ScopePresent
		snap.ScopeOK = !c.ScopePresent || hasScope(c.Scope, LoginScope)
		snap.AccessExpiresAt = c.ExpiresAt.UTC()
	case errors.Is(credErr, ErrAbsent):
		snap.Authority = PresenceAbsent
	default:
		snap.Authority = PresenceUnreadable
	}
	switch {
	case witnessErr != nil:
		snap.Witness = PresenceUnreadable
	case witnessOK:
		snap.Witness = PresencePresent
		snap.WitnessEpoch = hw.Epoch
	}

	if snap.Authority == PresenceAbsent {
		snap.Reason = ReasonAuthorityAbsent
		return snap
	}
	if snap.Authority == PresenceUnreadable {
		snap.Reason = ReasonAuthorityUnreadable
		return snap
	}
	if witnessErr != nil {
		snap.Reason = ReasonWitnessUnreadable
		return snap
	}
	if witnessOK {
		regressed := false
		if !c.EpochSet {
			regressed = hw.Fingerprint == Fingerprint(c.RefreshToken)
		} else {
			regressed = c.Epoch < hw.Epoch
		}
		if regressed {
			snap.State = StateRegressed
			return snap
		}
		if !chainWitnessVouches(c, hw, true, j, journalOK && journalErr == nil) {
			snap.State = StateUnknown
			snap.Reason = ReasonChainUnvouched
			return snap
		}
	}
	if quarantineErr != nil {
		snap.Reason = ReasonQuarantineUnreadable
		return snap
	}
	if quarantineOK && q.RefreshFingerprint == Fingerprint(c.RefreshToken) {
		snap.State = StateQuarantined
		return snap
	}
	if journalErr != nil {
		snap.Reason = ReasonJournalCorrupt
		return snap
	}
	if journalOK && j.RefreshFingerprint == Fingerprint(c.RefreshToken) {
		if c.EpochSet && c.Epoch < j.Epoch {
			snap.State = StateRegressed
			return snap
		}
		switch j.Phase {
		case PhaseSent:
			if !(c.EpochSet && c.Epoch > j.Epoch) {
				snap.State = StateUnknown
				snap.Reason = ReasonJournalSent
				return snap
			}
		case PhaseAnswered:
			// A journal the authority's later epoch already superseded is
			// applied or obsolete; its body does not set the state.
			if c.EpochSet && j.Epoch < c.Epoch {
				break
			}
			if j.Status != 200 {
				// Status must not call healthy what Refresh or Replay refuse:
				// read the same classification the refresher uses. A challenge
				// (428 / challenge_required, no 403/428/429 edge header) is
				// durable CHALLENGE; a terminal refusal whose quarantine write
				// failed kept its journal and is QUARANTINED; a possibly-spent
				// 5xx or unrecognised non-2xx journal is the durable
				// possibly-spent state and reports UNKNOWN; plain retryable
				// edge answers do not change the state on disk.
				class := terminalOrRetryable(j.Status, j.Mitigated, []byte(j.Body))
				switch {
				case errors.Is(class, ErrChallenge):
					snap.State = StateChallenge
					return snap
				case errors.Is(class, ErrTerminal):
					snap.State = StateQuarantined
					return snap
				case errors.Is(class, ErrPossiblySpent):
					snap.State = StateUnknown
					snap.Reason = ReasonJournalPossiblySpent
					return snap
				}
				break
			}
			// An unapplied 200 journal is replayed by the refresher from its
			// body. Validate the body with the same pure parser Replay uses,
			// without writing: a body Replay rejects would otherwise look
			// healthy here while every later refresh fails on the journal.
			if j.Epoch >= math.MaxInt64 {
				snap.Reason = ReasonJournalUnreplayable
				return snap
			}
			answeredAt := j.AnsweredAt
			if answeredAt.IsZero() {
				answeredAt = now
			}
			if _, err := parseTokenResponse([]byte(j.Body), c, answeredAt); err != nil {
				snap.Reason = ReasonJournalUnreplayable
				return snap
			}
		}
	}

	if c.ExpiresAt.Sub(now) < refreshMargin {
		snap.State = StateExpiring
	} else {
		snap.State = StateOK
	}
	return snap
}
