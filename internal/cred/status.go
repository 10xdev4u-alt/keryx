// The read-only status snapshot.
//
// Every status surface renders this one value. It reads the authority, the
// refresh journal, the high-water witness and the quarantine, and nothing else:
// it takes no lock, writes no file, and never names the refresher or the token
// endpoint. The struct carries enums, counts, booleans, timestamps and
// durations, never a token, body, header, fingerprint or other arbitrary string,
// so a UI string cannot leak credential material by accident.
package cred

import (
	"errors"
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
// say whether the journal is unanswered, the authority is absent, or one of the
// state files is unreadable.
type StatusReason string

const (
	ReasonNone                 StatusReason = ""
	ReasonJournalSent          StatusReason = "journal_sent"
	ReasonJournalCorrupt       StatusReason = "journal_corrupt"
	ReasonAuthorityAbsent      StatusReason = "authority_absent"
	ReasonAuthorityUnreadable  StatusReason = "authority_unreadable"
	ReasonWitnessUnreadable    StatusReason = "witness_unreadable"
	ReasonQuarantineUnreadable StatusReason = "quarantine_unreadable"
)

// Presence is whether a state file was read, absent, or unreadable. Unknown is
// not empty: unreadable is distinct from absent and maps to UNKNOWN.
type Presence string

const (
	PresencePresent    Presence = "present"
	PresenceAbsent     Presence = "absent"
	PresenceUnreadable Presence = "unreadable"
)

// JournalPhase is the journal's on-disk phase plus the two read outcomes a
// read-only surface must not collapse into "none": corrupt and absent.
type JournalPhase string

const (
	JournalPhaseNone     JournalPhase = "none"
	JournalPhaseSent     JournalPhase = "sent"
	JournalPhaseAnswered JournalPhase = "answered"
	JournalPhaseCorrupt  JournalPhase = "corrupt"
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
//	authority absent/unreadable -> UNKNOWN
//	witness unreadable          -> UNKNOWN
//	witness ahead of authority  -> REGRESSED (a restored snapshot)
//	quarantine unreadable       -> UNKNOWN
//	quarantine for this chain   -> QUARANTINED
//	journal corrupt             -> UNKNOWN
//	journal ahead of authority  -> REGRESSED
//	matching sent journal       -> UNKNOWN (outranks EXPIRING)
//	matching answered non-200   -> classify: challenge -> CHALLENGE;
//	                               terminal (quarantine write failed) -> QUARANTINED
//	exp - now < 10m             -> EXPIRING; else OK
//
// A journal for another refresh chain, or one the authority's later epoch has
// superseded, is still printed as the journal phase but does not set the state:
// the refresher would discard it rather than refuse.
func ReadStatus(authPath, stateDir string, now time.Time) StatusSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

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
			// Status must not call healthy what Refresh or Replay refuse: read
			// the same classification the refresher uses. A challenge
			// (428 / challenge_required, no edge header) is durable CHALLENGE;
			// a terminal refusal whose quarantine write failed kept its journal
			// and is QUARANTINED. 200 is answered success and retryable answers
			// do not change the state on disk.
			if !(c.EpochSet && j.Epoch < c.Epoch) && j.Status != 200 {
				class := terminalOrRetryable(j.Status, j.Mitigated, []byte(j.Body))
				switch {
				case errors.Is(class, ErrChallenge):
					snap.State = StateChallenge
					return snap
				case errors.Is(class, ErrTerminal):
					snap.State = StateQuarantined
					return snap
				}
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
