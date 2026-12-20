// The status surface: one snapshot, two encodings.
//
// RenderText and RenderJSON take the same cred.StatusSnapshot and read no clock,
// no file and no environment. The snapshot already resolved state and
// precedence at its injected checked_at, so text and JSON cannot disagree about
// what state the credential is in.
package ui

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

// Options carries what a rendering needs that is not part of the credential
// snapshot: the build's version string for the header. Everything else comes
// from the snapshot.
type Options struct {
	Version string
}

// RenderText renders the grep-friendly text lines. It never emits more than
// twelve lines and carries no color; color is never the only signal, and this
// surface has no color at all.
func RenderText(s cred.StatusSnapshot, opt Options) string {
	var b strings.Builder
	if len(opt.Version) > 0 {
		b.WriteString(t(keyHeader, opt.Version))
	} else {
		b.WriteString(t(keyHeaderPlain))
	}
	b.WriteString(t(keyLineState, stateText(s.State)))
	b.WriteString(t(keyLineAccess, accessText(s)))
	b.WriteString(t(keyLineCredential, credentialText(s)))
	b.WriteString(t(keyLineJournal, journalText(s)))
	b.WriteString(t(keyLineWitness, witnessText(s)))
	b.WriteString(t(keyLineAction, actionText(s)))
	return b.String()
}

// RenderJSON encodes the snapshot as one deterministic JSON object plus a
// trailing newline. The JSON is the contract the watchdog and tests read;
// RenderText is for a human at 2am.
func RenderJSON(s cred.StatusSnapshot) ([]byte, error) {
	data, err := json.MarshalIndent(s, jsonIndentPrefix, jsonIndentStep)
	if err != nil {
		return nil, err
	}
	return append(data, jsonNewline...), nil
}

func stateText(state cred.StatusState) string {
	switch state {
	case cred.StateOK:
		return t(keyStateOK)
	case cred.StateExpiring:
		return t(keyStateExpiring)
	case cred.StateUnknown:
		return t(keyStateUnknown)
	case cred.StateQuarantined:
		return t(keyStateQuarantined)
	case cred.StateRegressed:
		return t(keyStateRegressed)
	case cred.StateChallenge:
		return t(keyStateChallenge)
	default:
		return t(keyStateUnknown)
	}
}

func accessText(s cred.StatusSnapshot) string {
	if !s.HasAccessToken {
		return t(keyAccessNone)
	}
	remaining := s.AccessExpiresAt.Sub(s.CheckedAt)
	clock := s.AccessExpiresAt.UTC().Format(t(keyClock))
	if remaining > 0 {
		return t(keyAccessValid, durationText(remaining), clock)
	}
	return t(keyAccessExpired, durationText(remaining), clock)
}

func durationText(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	secs := int64(d / time.Second)
	h := secs / 3600
	m := (secs % 3600) / 60
	s := secs % 60
	switch {
	case h > 0:
		return t(keyDurationHMS, h, m, s)
	case m > 0:
		return t(keyDurationMS, m, s)
	default:
		return t(keyDurationS, s)
	}
}

func credentialText(s cred.StatusSnapshot) string {
	switch s.Authority {
	case cred.PresencePresent:
		scope := t(keyScopeNotRecorded)
		if s.ScopePresent {
			if s.ScopeOK {
				scope = t(keyScopeOK)
			} else {
				scope = t(keyScopeMissing)
			}
		}
		if s.EpochSet {
			return t(keyCredentialEpoch, s.Epoch, scope)
		}
		return t(keyCredentialNoEpoch, scope)
	case cred.PresenceAbsent:
		return t(keyCredentialAbsent)
	default:
		return t(keyCredentialUnreadable)
	}
}

func journalText(s cred.StatusSnapshot) string {
	switch s.JournalPhase {
	case cred.JournalPhaseNone:
		return t(keyJournalNone)
	case cred.JournalPhaseSent:
		return t(keyJournalSent)
	case cred.JournalPhaseAnswered:
		return t(keyJournalAnswered, s.JournalStatus)
	default:
		return t(keyJournalCorrupt)
	}
}

func witnessText(s cred.StatusSnapshot) string {
	switch s.Witness {
	case cred.PresencePresent:
		return t(keyWitnessEpoch, s.WitnessEpoch)
	case cred.PresenceUnreadable:
		return t(keyWitnessUnreadable)
	default:
		return t(keyWitnessAbsent)
	}
}

func actionText(s cred.StatusSnapshot) string {
	switch s.State {
	case cred.StateOK:
		return t(keyActionOK)
	case cred.StateExpiring:
		return t(keyActionExpiring)
	case cred.StateUnknown:
		return unknownActionText(s)
	case cred.StateQuarantined:
		return t(keyActionQuarantined)
	case cred.StateRegressed:
		return t(keyActionRegressed)
	case cred.StateChallenge:
		return t(keyActionChallenge)
	default:
		return t(keyActionUnknownOther)
	}
}

func unknownActionText(s cred.StatusSnapshot) string {
	switch s.Reason {
	case cred.ReasonJournalSent:
		if s.HasAccessToken && s.AccessExpiresAt.After(s.CheckedAt) {
			deadline := s.AccessExpiresAt.UTC().Format(t(keyMinuteClock))
			return t(keyActionUnknownSent, deadline)
		}
		return t(keyActionUnknownExpired)
	case cred.ReasonAuthorityAbsent:
		return t(keyActionUnknownAbsent)
	case cred.ReasonAuthorityUnreadable:
		return t(keyActionUnknownAuthority)
	case cred.ReasonWitnessUnreadable:
		return t(keyActionUnknownWitness)
	case cred.ReasonQuarantineUnreadable:
		return t(keyActionUnknownQuarantine)
	case cred.ReasonJournalCorrupt:
		return t(keyActionUnknownJournal)
	default:
		return t(keyActionUnknownOther)
	}
}
