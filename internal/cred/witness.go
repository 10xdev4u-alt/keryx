// The high-water witness.
//
// It is the last epoch this program applied for one refresh-token chain, kept
// outside reach of a restore of the authority: auth.json.bak holds a previous,
// spent refresh token, and restoring it would otherwise look like an ordinary
// older file. It lives beside the journal rather than in the authority because a
// backup restores the authority and nothing else.
//
// The chain is the fingerprint of the refresh token. A re-login mints a new
// token and drops the epoch, so its witness must not refuse the new chain; a
// pre-keryx .bak carries the previous token of the same chain, so it must.
package cred

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// WitnessPath is where the high-water witness lives for one state directory.
// The login writes it, the refresher reads it, and the status snapshot reads it
// through this one path.
func WitnessPath(stateDir string) string {
	return filepath.Join(stateDir, "credential-epoch")
}

func (r *Refresher) highWaterPath() string {
	return WitnessPath(r.StateDir)
}

// ErrWitnessUnreadable means a witness file exists but cannot be read or parsed.
// It is deliberately not ErrUnknownOutcome: no POST is in question here, and the
// question the witness answers — whether the authority on disk is a restore — has
// no safe default. A refresh refuses, and a daemon must not open its port.
var ErrWitnessUnreadable = errors.New("credential witness is unreadable")

// highWater is the last epoch this program applied for one refresh-token chain,
// kept outside reach of a restore of the authority: auth.json.bak holds a
// previous, spent refresh token, and restoring it would otherwise look like an
// ordinary older file.
//
// The chain is the fingerprint of the refresh token. A re-login mints a new
// token and drops the epoch, so its witness must not refuse the new chain; a
// pre-keryx .bak carries the previous token of the same chain, so it must.
type highWater struct {
	Epoch       int64  `json:"epoch"`
	Fingerprint string `json:"refresh_fingerprint,omitempty"`
	// ChainID binds the witness to the credential_chain that wrote it. Empty
	// means a pre-#55 witness or a legacy writer; verifyChainWitness refuses
	// a changed token when such a witness names the current authority's refresh
	// token (an older keryx login rewrote the witness without the marker).
	ChainID string `json:"credential_chain,omitempty"`
}

// Witness is a read-only view of the high-water record: the epoch and
// refresh-token fingerprint of the chain this state directory last applied.
type Witness struct {
	Epoch       int64
	Fingerprint string
	ChainID     string
}

// ReadWitness returns the witness for stateDir. ok is false when there is no
// witness; bytes that cannot be read or parsed are ErrWitnessUnreadable, while
// an empty stateDir is a caller error (not an unreadable witness).
func ReadWitness(stateDir string) (Witness, bool, error) {
	if stateDir == "" {
		return Witness{}, false, errors.New("cred: no state directory for the witness")
	}
	r := &Refresher{StateDir: stateDir}
	hw, ok, err := r.readWitness()
	if err != nil || !ok {
		return Witness{}, ok, err
	}
	return Witness{Epoch: hw.Epoch, Fingerprint: hw.Fingerprint, ChainID: hw.ChainID}, true, nil
}

// recordHighWater keeps a chain's witness monotonic and replaces it when the
// chain changes. A late journal replay must not lower a witness a newer apply
// raised; a re-login's first apply must not be refused by the old chain's.
func (r *Refresher) recordHighWater(c Credential, healChain bool) error {
	fp := Fingerprint(c.RefreshToken)
	outChain := c.ChainID
	if !healChain {
		// A repair may preserve the chain marker the witness already carries,
		// but it must never add one: without an existing witness it stays
		// chainless, and an existing chain id is copied below.
		outChain = ""
	}
	next := highWater{Epoch: c.Epoch, Fingerprint: fp, ChainID: outChain}
	if data, err := os.ReadFile(r.highWaterPath()); err == nil {
		var hw highWater
		if err := json.Unmarshal(data, &hw); err != nil {
			return fmt.Errorf("high-water epoch is not JSON: %v", err)
		}
		if !healChain {
			next.ChainID = hw.ChainID
		}
		// Same chain: only move forward. A different chain, including a legacy
		// file written before fingerprints existed, replaces the witness. A
		// same-chain witness written before chain markers is healed with the
		// higher epoch and the chain marker only when healChain is true; a
		// witness that already names another chain is never overwritten here.
		if hw.Fingerprint == fp && hw.Epoch >= c.Epoch {
			if c.ChainID == "" || hw.ChainID == c.ChainID {
				return nil
			}
			if hw.ChainID != "" || !healChain {
				return nil
			}
			next.Epoch = hw.Epoch
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return writeFileAtomic(r.highWaterPath(), append(data, '\n'))
}

// readWitness returns the witness and whether there is one. A witness that
// cannot be read is ErrWitnessUnreadable: the caller must not guess what an epoch
// it could not parse would have said.
func (r *Refresher) readWitness() (highWater, bool, error) {
	return readWitnessFile(r.StateDir)
}

// readWitnessFile is the read-only witness read shared by the refresher and the
// status snapshot. An absent file is not an error; a file that exists and cannot
// be read or parsed is ErrWitnessUnreadable.
func readWitnessFile(stateDir string) (highWater, bool, error) {
	path := WitnessPath(stateDir)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return highWater{}, false, nil
	}
	if err != nil {
		return highWater{}, false, fmt.Errorf("%w: read %s: %v", ErrWitnessUnreadable, path, err)
	}
	var hw highWater
	if err := json.Unmarshal(data, &hw); err != nil {
		return highWater{}, false, fmt.Errorf("%w: %s is not JSON: %v", ErrWitnessUnreadable, path, err)
	}
	return hw, true, nil
}

// replaceWitness writes the witness unconditionally. A refresh may only move it
// forward for the chain it saw; a login is a deliberate replacement, and the case
// it exists to repair — the same chain already recorded at a higher epoch — is
// exactly the one recordHighWater's monotonic rule would keep.
func (r *Refresher) replaceWitness(c Credential) error {
	data, err := json.Marshal(highWater{Epoch: c.Epoch, Fingerprint: Fingerprint(c.RefreshToken), ChainID: c.ChainID})
	if err != nil {
		return err
	}
	return writeFileAtomic(r.highWaterPath(), append(data, '\n'))
}

// refuseRestore stops when the authority carries a lower epoch than one already
// applied for its chain. An unset epoch is not automatically a restore: a fresh
// Hermes login rebuilds providers.nous from a whitelist and drops the key. The
// fingerprint decides which case it is. A new chain passes; the same chain with
// its epoch dropped is a pre-keryx .bak, whose token has been spent.
//
// A new chain that carries an epoch *below* the witness is refused here as well,
// because the fingerprint cannot prove it is new: a re-login's first refresh
// gets out of that state through `keryx login`, which replaces the witness after
// the authority; refusing in the refresh is what keeps a restored file from
// being posted.
func (r *Refresher) refuseRestore(c Credential) error {
	hw, hasWitness, err := r.readWitness()
	if err != nil {
		return err
	}
	if !hasWitness {
		return nil
	}
	if !c.EpochSet {
		if hw.Fingerprint != Fingerprint(c.RefreshToken) {
			// Another chain (or a pre-fingerprint witness): the witness is not
			// about this authority. Pass without unlinking, so a later restore
			// of the old chain is still caught.
			return nil
		}
		return fmt.Errorf("%w: the authority has no epoch but its refresh token is the one already refreshed to epoch %d; this is a pre-keryx backup",
			ErrEpochRegressed, hw.Epoch)
	}
	if c.Epoch < hw.Epoch {
		return fmt.Errorf("%w: the authority carries epoch %d but %d was already applied; a backup or snapshot was restored, and its refresh token is spent",
			ErrEpochRegressed, c.Epoch, hw.Epoch)
	}
	return nil
}
