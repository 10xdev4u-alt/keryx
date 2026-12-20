package cred

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Phase is the journal's whole state machine: a refresh is either sent and
// unanswered, or answered and recorded. There is no "in progress" between them,
// because there is no way to observe that state after a crash.
type Phase string

const (
	PhaseSent     Phase = "sent"
	PhaseAnswered Phase = "answered"
)

// Journal is the durable record of a refresh that may have rotated the token.
//
// A crash after the portal receives the POST but before the answer is applied
// leaves only one safe assumption: the refresh may have happened. This file is
// what makes that assumption actionable instead of fatal.
type Journal struct {
	Phase              Phase     `json:"phase"`
	Epoch              int64     `json:"epoch"`
	SentAt             time.Time `json:"sent_at"`
	RefreshFingerprint string    `json:"refresh_fingerprint"`
	AnsweredAt         time.Time `json:"answered_at,omitempty"`
	Status             int       `json:"status,omitempty"`
	Body               string    `json:"body,omitempty"`
	// Mitigated is the edge's x-vercel-mitigated value. A replay has no
	// response headers to read, so the classification of a 403/429 answer
	// depends on the header being journaled with the answer.
	Mitigated string `json:"mitigated,omitempty"`
	// ChainID is the login chain this answer belongs to, written by this build
	// so a partial apply can be validated without trusting a markerless witness.
	// Older writers omit it; repair of a chainless witness requires it.
	ChainID string `json:"credential_chain,omitempty"`
}

// ErrJournalCorrupt means a journal exists but cannot be trusted. It is not the
// same as no journal: no journal permits a refresh, a corrupt one forbids it.
var ErrJournalCorrupt = errors.New("refresh journal is unreadable")

// ReadJournal returns the journal, whether it exists, and an error only when a
// file exists that cannot be trusted.
func ReadJournal(path string) (Journal, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Journal{}, false, nil
	}
	if err != nil {
		return Journal{}, false, fmt.Errorf("%w: %v", ErrJournalCorrupt, err)
	}
	var j Journal
	if err := json.Unmarshal(data, &j); err != nil {
		return Journal{}, false, fmt.Errorf("%w: not JSON: %v", ErrJournalCorrupt, err)
	}
	if err := j.validate(); err != nil {
		return Journal{}, false, err
	}
	return j, true, nil
}

// WriteJournal writes atomically: temp in the same directory, fsync, rename,
// then fsync the directory. The caller writes "sent" before the POST, so this
// path must be durable, not merely fast.
func WriteJournal(path string, j Journal) error {
	if j.Phase == PhaseSent && j.Status != 0 {
		return fmt.Errorf("journal: a sent phase cannot carry status %d", j.Status)
	}
	if j.Phase == PhaseAnswered && j.Status == 0 {
		return fmt.Errorf("journal: an answered phase must carry the portal's status")
	}
	if err := j.validate(); err != nil {
		return err
	}
	if j.SentAt.IsZero() {
		j.SentAt = time.Now().UTC()
	}
	if j.Phase == PhaseAnswered && j.AnsweredAt.IsZero() {
		j.AnsweredAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	// The journal owns its directory: it lives in keryx's state dir, not in
	// Hermes's, so creating it is this file's business and not the caller's.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("journal directory: %w", err)
	}
	return writeFileAtomic(path, data)
}

// RemoveJournal deletes the journal and fsyncs the directory. Removing a
// journal that is already gone is success: the desired end state is "absent".
func RemoveJournal(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (j Journal) validate() error {
	switch j.Phase {
	case PhaseSent, PhaseAnswered:
	default:
		return fmt.Errorf("%w: unknown phase %q", ErrJournalCorrupt, j.Phase)
	}
	if j.Epoch < 0 {
		return fmt.Errorf("%w: epoch %d is negative", ErrJournalCorrupt, j.Epoch)
	}
	if j.RefreshFingerprint == "" {
		return fmt.Errorf("%w: no refresh fingerprint", ErrJournalCorrupt)
	}
	if j.Phase == PhaseAnswered && j.Status == 0 {
		return fmt.Errorf("%w: answered without a status", ErrJournalCorrupt)
	}
	return nil
}
