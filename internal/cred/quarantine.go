// The credential quarantine.
//
// A terminal refusal from the portal means the grant itself is dead: only a new
// sign-in mints one that works. Without a record, every later 401 or ticker
// tick reads the same authority and POSTs the rejected refresh token again. The
// quarantine is that record, kept beside the journal and the witness so it
// survives a restart and cannot be erased by restoring the authority alone.
//
// It is bound to the refresh-token fingerprint the portal refused. A record for
// a different chain is stale and ignored; a new login replaces the authority and
// removes the file. A restored older copy of the same chain still carries the
// same fingerprint, so it stays quarantined.
package cred

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrQuarantineUnreadable means a quarantine file exists but cannot be read or
// parsed. The caller must not guess whether the grant is quarantined; a refresh
// refuses and the daemon does not serve the credential.
var ErrQuarantineUnreadable = errors.New("credential quarantine is unreadable")

// Quarantine records one terminal refusal. Reason is a closed-set label, never
// portal text; the epoch is kept for forensics and status surfaces.
type Quarantine struct {
	RefreshFingerprint string `json:"refresh_fingerprint"`
	Epoch              int64  `json:"epoch,omitempty"`
	EpochSet           bool   `json:"epoch_set,omitempty"`
	Reason             string `json:"reason,omitempty"`
	QuarantinedAt      string `json:"quarantined_at,omitempty"`
}

// QuarantinePath is where the quarantine lives for one state directory.
func QuarantinePath(stateDir string) string {
	return filepath.Join(stateDir, "credential-quarantine.json")
}

// ReadQuarantine returns the quarantine record and whether one exists. A file
// that cannot be read or parsed is ErrQuarantineUnreadable, not "absent": the
// difference is whether it is safe to POST the refresh token.
func ReadQuarantine(stateDir string) (Quarantine, bool, error) {
	path := QuarantinePath(stateDir)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Quarantine{}, false, nil
	}
	if err != nil {
		return Quarantine{}, false, fmt.Errorf("%w: read %s: %v", ErrQuarantineUnreadable, path, err)
	}
	var q Quarantine
	if err := json.Unmarshal(data, &q); err != nil {
		return Quarantine{}, false, fmt.Errorf("%w: %s is not JSON: %v", ErrQuarantineUnreadable, path, err)
	}
	if !validRefreshFingerprint(q.RefreshFingerprint) {
		return Quarantine{}, false, fmt.Errorf("%w: %s does not carry a valid refresh-token fingerprint", ErrQuarantineUnreadable, path)
	}
	return q, true, nil
}

// validRefreshFingerprint accepts the exact shape Fingerprint writes:
// sha256: followed by 16 lowercase hex digits. A malformed but valid-JSON
// record must not be mistaken for a stale chain and ignored.
func validRefreshFingerprint(s string) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+16 || !strings.HasPrefix(s, prefix) {
		return false
	}
	for _, c := range s[len(prefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// CheckQuarantine returns the terminal refusal an already-quarantined credential
// earns, or nil. A record for another refresh token is stale and ignored. An
// unreadable file returns ErrQuarantineUnreadable so the caller refuses rather
// than guesses.
func CheckQuarantine(c Credential, stateDir string) error {
	q, ok, err := ReadQuarantine(stateDir)
	if err != nil {
		return err
	}
	if !ok || q.RefreshFingerprint != Fingerprint(c.RefreshToken) {
		return nil
	}
	epoch := ""
	if q.EpochSet {
		epoch = fmt.Sprintf(" at epoch %d", q.Epoch)
	}
	return fmt.Errorf("%w: this grant was quarantined after a terminal refusal%s; run `keryx login` to mint a new one", ErrTerminal, epoch)
}

// recordQuarantine persists a terminal refusal for the credential the refresher
// judged under auth.lock. The caller already holds the lock.
func (r *Refresher) recordQuarantine(c Credential) error {
	if err := os.MkdirAll(r.StateDir, 0o700); err != nil {
		return fmt.Errorf("quarantine directory: %w", err)
	}
	q := Quarantine{
		RefreshFingerprint: Fingerprint(c.RefreshToken),
		Epoch:              c.Epoch,
		EpochSet:           c.EpochSet,
		Reason:             "terminal_refusal",
		QuarantinedAt:      r.now().UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(q)
	if err != nil {
		return err
	}
	return writeFileAtomic(QuarantinePath(r.StateDir), append(data, '\n'))
}

// RemoveQuarantine deletes the quarantine record. Removing one that is already
// gone is success, like RemoveJournal.
func RemoveQuarantine(stateDir string) error {
	path := QuarantinePath(stateDir)
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	d, err := os.Open(stateDir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
