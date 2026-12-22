// The read-only health snapshot behind GET /health.
//
// ReadStatus answers "what is my state?" and deliberately refuses to guess when
// auth.lock is held: it reports UNKNOWN state_changing instead of reading a
// generation that may be mid-write. /health asks a narrower question — "can the
// proxy serve a request right now?" — and the serving path reads the authority
// on every request without auth.lock. Calling ReadStatus directly from /health
// would therefore report state_changing against this daemon's own ticker while
// it holds auth.lock during a refresh POST, and mapping that blindly to 503
// would make the five-minute timer restart a healthy daemon in a loop.
//
// ReadHealth keeps the stable ReadStatus snapshot first. Only when the snapshot
// could not be established because the lock is held (state_changing) does it
// fall back to the same read-only readiness question the serving path asks: an
// authority that parses, a quarantine check that passes, and an access token
// whose expires_at is still in the future. The fallback never refreshes, never
// writes, and never creates auth.lock. The snapshot's UNKNOWN/state_changing
// fields stay in the answer so the operator sees why the generation was not
// read; a peer writer (a login or another refresh) is treated like this
// daemon's own ticker, because a held lock alone does not stop the proxy from
// serving an unexpired token on disk.
package cred

import "time"

// HealthSnapshot is the closed, secret-free result of ReadHealth. Like
// StatusSnapshot it has no []byte and no arbitrary-string field: every string
// field is a closed-set enum, a boolean or a timestamp.
type HealthSnapshot struct {
	OK           bool         `json:"ok"`
	State        StatusState  `json:"state"`
	Reason       StatusReason `json:"reason,omitempty"`
	JournalPhase JournalPhase `json:"journal_phase"`
	CheckedAt    time.Time    `json:"checked_at"`
}

// ReadHealth builds the health snapshot from disk without mutating it. now is
// the clock for expiry comparisons; zero means time.Now().UTC().
//
// Healthy (OK true, HTTP 200):
//   - OK or EXPIRING: the normal snapshot says the credential is readable and
//     the refresh path/ticker owns the grant (EXPIRING includes an already-
//     expired access token when no blocking journal exists; health reports
//     credential ownership and an open refresh path, not upstream reachability);
//   - UNKNOWN journal_sent or journal_possibly_spent with a present authority
//     and an access token whose expires_at is after now: the unexpired token
//     still serves; once it expires those states answer 503;
//   - UNKNOWN state_changing (auth.lock held by this daemon's ticker or a peer)
//     when a direct read-only check finds a parsable authority, no matching
//     quarantine and an unexpired access token.
//
// Everything else is unhealthy (OK false, HTTP 503): absent/unreadable
// authority, unreadable witness, REGRESSED, unreadable quarantine, QUARANTINED,
// corrupt or unreplayable journal, CHALLENGE, lock_unverifiable, an unknown
// reason, and journal_sent/journal_possibly_spent once the access token has
// expired.
func ReadHealth(authPath, stateDir string, now time.Time) HealthSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	snap := ReadStatus(authPath, stateDir, now)
	h := HealthSnapshot{
		State:        snap.State,
		Reason:       snap.Reason,
		JournalPhase: snap.JournalPhase,
		CheckedAt:    snap.CheckedAt,
	}
	if h.CheckedAt.IsZero() {
		h.CheckedAt = now
	}

	switch snap.State {
	case StateOK, StateExpiring:
		h.OK = true
	case StateUnknown:
		switch snap.Reason {
		case ReasonJournalSent, ReasonJournalPossiblySpent:
			h.OK = snapshotHasUnexpiredToken(snap, now)
		case ReasonStateChanging:
			h.OK = unexpiredTokenReady(authPath, stateDir, now)
		}
	}
	return h
}

// snapshotHasUnexpiredToken is the journal_sent / journal_possibly_spent gate:
// those snapshots carry the authority's token fields and the token has to be
// unexpired for the proxy to keep serving.
func snapshotHasUnexpiredToken(snap StatusSnapshot, now time.Time) bool {
	return snap.Authority == PresencePresent &&
		snap.HasAccessToken &&
		!snap.AccessExpiresAt.IsZero() &&
		snap.AccessExpiresAt.After(now)
}

// unexpiredTokenReady is the lock-held readiness check. It mirrors the
// unconditional checks diskCredential.AccessToken makes before serving: the
// authority parses, the grant is not quarantined, and the access token is
// present, and it adds the expiry requirement health needs before calling a
// state without a stable snapshot healthy. It only reads: Read, ReadQuarantine
// and CheckQuarantine never take auth.lock, never write and never POST.
func unexpiredTokenReady(authPath, stateDir string, now time.Time) bool {
	c, err := Read(authPath)
	if err != nil {
		return false
	}
	if err := CheckQuarantine(c, stateDir); err != nil {
		return false
	}
	return c.AccessToken != "" && c.ExpiresAt.After(now)
}
