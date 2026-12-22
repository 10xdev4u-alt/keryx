package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// HealthState is the closed six-state vocabulary GET /health reports. It
// mirrors cred.StatusState without importing cred, so the proxy stays
// independent of the credential package and cannot reach its write paths.
type HealthState string

const (
	HealthStateOK          HealthState = "OK"
	HealthStateExpiring    HealthState = "EXPIRING"
	HealthStateUnknown     HealthState = "UNKNOWN"
	HealthStateQuarantined HealthState = "QUARANTINED"
	HealthStateRegressed   HealthState = "REGRESSED"
	HealthStateChallenge   HealthState = "CHALLENGE"
)

// HealthReason refines UNKNOWN. It is a closed set; an unknown value is
// rejected by normalizeHealth rather than echoed to a caller.
type HealthReason string

const (
	HealthReasonNone                 HealthReason = ""
	HealthReasonJournalSent          HealthReason = "journal_sent"
	HealthReasonJournalPossiblySpent HealthReason = "journal_possibly_spent"
	HealthReasonChainUnvouched       HealthReason = "chain_unvouched"
	HealthReasonJournalCorrupt       HealthReason = "journal_corrupt"
	HealthReasonJournalUnreplayable  HealthReason = "journal_unreplayable"
	HealthReasonAuthorityAbsent      HealthReason = "authority_absent"
	HealthReasonAuthorityUnreadable  HealthReason = "authority_unreadable"
	HealthReasonWitnessUnreadable    HealthReason = "witness_unreadable"
	HealthReasonQuarantineUnreadable HealthReason = "quarantine_unreadable"
	HealthReasonStateChanging        HealthReason = "state_changing"
	HealthReasonLockUnverifiable     HealthReason = "lock_unverifiable"
)

// HealthJournalPhase is the journal's on-disk phase as the read-only health
// check observed it.
type HealthJournalPhase string

const (
	HealthJournalNone     HealthJournalPhase = "none"
	HealthJournalSent     HealthJournalPhase = "sent"
	HealthJournalAnswered HealthJournalPhase = "answered"
	HealthJournalCorrupt  HealthJournalPhase = "corrupt"
	HealthJournalUnknown  HealthJournalPhase = "unknown"
)

// Health is the whole input to GET /health's answer. It has no []byte and no
// arbitrary-string field, so a health response cannot carry a token, a portal
// body, a request header or a fingerprint even by mistake. OK is the readiness
// decision: true means the daemon can serve, which is also the HTTP 200
// condition.
type Health struct {
	OK           bool
	State        HealthState
	Reason       HealthReason
	JournalPhase HealthJournalPhase
	CheckedAt    time.Time
}

// HealthFunc reports whether the daemon can currently serve. It is disk-only:
// no network, no refresh, no POST, no writes and no lock-file creation. The
// command wires it from the credential snapshot; the proxy calls it only for
// GET /health, after Host, route, Origin, Sec-Fetch-Site and body gates.
type HealthFunc func(ctx context.Context) Health

// healthPayload is the exact JSON wire schema. Keep it in step with
// docs/subsystems/proxy.md and docs/runbook/unit.md, and with the byte-exact
// healthy-body patterns in scripts/keryx-healthcheck.sh: a new field or
// reordering makes the watchdog reject this daemon and restart it every tick
// until the script ships alongside.
type healthPayload struct {
	OK           bool               `json:"ok"`
	State        HealthState        `json:"state"`
	Reason       HealthReason       `json:"reason,omitempty"`
	JournalPhase HealthJournalPhase `json:"journal_phase"`
	CheckedAt    time.Time          `json:"checked_at"`
}

func validHealthState(s HealthState) bool {
	switch s {
	case HealthStateOK, HealthStateExpiring, HealthStateUnknown,
		HealthStateQuarantined, HealthStateRegressed, HealthStateChallenge:
		return true
	}
	return false
}

func validHealthReason(r HealthReason) bool {
	switch r {
	case HealthReasonNone, HealthReasonJournalSent, HealthReasonJournalPossiblySpent,
		HealthReasonChainUnvouched, HealthReasonJournalCorrupt, HealthReasonJournalUnreplayable,
		HealthReasonAuthorityAbsent, HealthReasonAuthorityUnreadable,
		HealthReasonWitnessUnreadable, HealthReasonQuarantineUnreadable,
		HealthReasonStateChanging, HealthReasonLockUnverifiable:
		return true
	}
	return false
}

func validHealthJournalPhase(p HealthJournalPhase) bool {
	switch p {
	case HealthJournalNone, HealthJournalSent, HealthJournalAnswered,
		HealthJournalCorrupt, HealthJournalUnknown:
		return true
	}
	return false
}

// healthReady is the readiness allowlist: which (state, reason) pairs may serve
// a 200 when the injected checker says OK. Everything else is fail-closed, so a
// wiring bug that marks a quarantined or regressed credential healthy still
// answers 503.
func healthReady(state HealthState, reason HealthReason) bool {
	switch state {
	case HealthStateOK, HealthStateExpiring:
		return true
	case HealthStateUnknown:
		switch reason {
		case HealthReasonJournalSent, HealthReasonJournalPossiblySpent, HealthReasonStateChanging:
			return true
		}
	}
	return false
}

// normalizeHealth makes the response fail closed: closed enums only, a
// consistent state/reason pair, and OK only for the allowlisted pairs. An
// absent checker (zero Health) becomes UNKNOWN/unknown/503, never healthy.
func normalizeHealth(h Health) healthPayload {
	p := healthPayload{
		OK:           h.OK,
		State:        h.State,
		Reason:       h.Reason,
		JournalPhase: h.JournalPhase,
		CheckedAt:    h.CheckedAt.UTC(),
	}
	if p.CheckedAt.IsZero() {
		p.CheckedAt = time.Now().UTC()
	}
	if !validHealthState(p.State) {
		return healthPayload{State: HealthStateUnknown, JournalPhase: HealthJournalUnknown, CheckedAt: p.CheckedAt}
	}
	if !validHealthReason(p.Reason) {
		p.Reason = ""
		p.OK = false
	}
	if p.State != HealthStateUnknown && p.Reason != "" {
		p.Reason = ""
		p.OK = false
	}
	if !validHealthJournalPhase(p.JournalPhase) {
		p.JournalPhase = HealthJournalUnknown
		p.OK = false
	}
	// A corrupt journal can never be healthy, even if a checker hands back
	// OK/EXPIRING with that phase. An unknown phase is only allowed for the
	// lock-held state_changing answer (the snapshot did not read the journal).
	if p.JournalPhase == HealthJournalCorrupt || (p.JournalPhase == HealthJournalUnknown && p.Reason != HealthReasonStateChanging) {
		p.OK = false
	}
	if p.OK && !healthReady(p.State, p.Reason) {
		p.OK = false
	}
	return p
}

// serveHealth answers GET /health locally. It never touches the token source,
// the rotator or the upstream client, and logs only the closed fields it
// returns.
func (s *Server) serveHealth(w http.ResponseWriter, r *http.Request) {
	var report Health
	if s.health != nil {
		report = s.health(r.Context())
	}
	payload := normalizeHealth(report)
	data, err := json.Marshal(payload)
	if err != nil {
		// Booleans, closed enums and a timestamp cannot fail to encode; keep a
		// safe fail-closed answer if that ever changes.
		s.refuse(w, r, http.StatusServiceUnavailable, "health_unavailable", "keryx could not encode its health state")
		return
	}
	status := http.StatusServiceUnavailable
	if payload.OK {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if _, err := w.Write(append(data, '\n')); err != nil {
		s.logf("%s %s -> %d, health write: %v", r.Method, r.URL.Path, status, err)
		return
	}
	s.logf("%s %s -> %d ok=%v state=%s reason=%s journal=%s",
		r.Method, r.URL.Path, status, payload.OK, payload.State, payload.Reason, payload.JournalPhase)
}
