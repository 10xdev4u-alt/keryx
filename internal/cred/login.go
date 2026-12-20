// Login: turning a grant into a stored authority, and the no-browser path.
//
// Two things live here. The first is the document half: a login answers with the
// same token shape a refresh does, and the store has to accept it before it
// touches the authority. The second is the path a headless machine uses when the
// portal's device flow is not reachable — `keryx login --paste` — which reads the
// blob another client printed and stores it under the same rules.
//
// The epoch rules are the ones refresh already enforces. A login over an existing
// authority is the next epoch, never a reset: the witness outside the authority
// names the chain it belongs to, so a new refresh token replaces the witness
// while a stale `.bak` is still refused. A login over a file that cannot be read
// is refused, not overwritten: that file is the evidence of what happened.
package cred

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// LoginScope is the only scope this program can use: the stored access token is
// the inference bearer, and a credential without it is a login that succeeded
// and cannot serve.
const LoginScope = "inference:invoke"

// ErrLoginRefused means the pasted grant is not something this program can
// store: no token, no usable expiry, or no inference scope. It is a human
// decision (exit 2), not a retry.
var ErrLoginRefused = errors.New("login grant refused")

// ErrStoredUnwitnessed means the authority was written but the witness could
// not be. The credential is real and serves; what is missing is the restore
// refusal, because a witness that was never written cannot compare an epoch. It
// is reported separately so a caller never says "the authority was not changed"
// about a login that did change it, and never promises a refusal that will not
// happen.
var ErrStoredUnwitnessed = errors.New("credential stored, but the witness could not be written")

// ErrStoredQuarantined means the authority and witness were replaced but the
// old quarantine could not be removed. The new grant is stored; a leftover
// record that cannot be read (or that names the new fingerprint) would still
// block it, so the caller reports both instead of "the authority was not
// changed".
var ErrStoredQuarantined = errors.New("credential stored, but the old quarantine could not be removed")

// ParseLoginGrant accepts the JSON a login produces and returns the credential
// to store.
//
// Two shapes are accepted, because both are things a human can paste: a full
// `auth.json` document (the `providers` key decides), and a bare token object
// like the one the token endpoint answers with. Expiry comes from `expires_at`
// when it is there, otherwise from the access token's own `exp` claim, otherwise
// from `expires_in`. If none of the three is present the grant is refused:
// inventing an expiry is the one thing a credential store must never do.
func ParseLoginGrant(data []byte, now time.Time) (Credential, error) {
	if looksLikeAuthDocument(data) {
		nous, err := nousEntry(data)
		if err != nil {
			return Credential{}, err
		}
		c, err := loginCredential(nous, now)
		if err != nil {
			return Credential{}, err
		}
		// A pasted document carries the epoch of the file it came from, which is
		// how StoreLogin tells a new chain from a snapshot of a spent one.
		c.Epoch, c.EpochSet, err = pastedEpoch(nous)
		if err != nil {
			return Credential{}, err
		}
		return c, nil
	}

	var body map[string]json.RawMessage
	if err := unmarshalObject(data, &body); err != nil {
		return Credential{}, err
	}
	return loginCredential(body, now)
}

// nousEntry returns providers.nous from a pasted auth.json.
//
// The shape checks are a paste's own: a document whose providers or nous entry
// is not an object is malformed, and a document with no nous entry is not a grant
// at all. A file with only another provider is a base for StoreLogin to insert
// into, never something to parse as a credential.
func nousEntry(data []byte) (map[string]json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := unmarshalObject(data, &top); err != nil {
		return nil, err
	}
	var providers map[string]json.RawMessage
	if err := json.Unmarshal(top["providers"], &providers); err != nil {
		return nil, fmt.Errorf("%w: providers is not an object", ErrLoginRefused)
	}
	if providers == nil {
		return nil, fmt.Errorf("%w: providers is null", ErrLoginRefused)
	}
	var nous map[string]json.RawMessage
	if err := json.Unmarshal(providers["nous"], &nous); err != nil {
		return nil, fmt.Errorf("%w: providers.nous is not an object", ErrLoginRefused)
	}
	if nous == nil {
		return nil, fmt.Errorf("%w: no providers.nous entry", ErrLoginRefused)
	}
	return nous, nil
}

// pastedEpoch reads the epoch a pasted document carries. Absent is a Hermes-era
// file and stays absent; a malformed one is refused, because the store uses it to
// decide whether the document is newer than the authority it is about to replace.
func pastedEpoch(nous map[string]json.RawMessage) (int64, bool, error) {
	raw, ok := nous["credential_epoch"]
	if !ok {
		return 0, false, nil
	}
	var epoch *int64 // a pointer rejects an explicit null, which unmarshals to 0
	if err := json.Unmarshal(raw, &epoch); err != nil || epoch == nil || *epoch < 0 {
		return 0, false, fmt.Errorf("%w: providers.nous.credential_epoch is not a non-negative integer", ErrLoginRefused)
	}
	return *epoch, true, nil
}

// loginCredential applies the login rules to one token object, which is either
// the bare answer the portal prints or the providers.nous entry of a pasted
// document. They are the same fields, so they get the same parse: a whole-file
// paste that required expires_at where the bare one accepted expires_in would
// fail the recovery path for no reason a human could see.
func loginCredential(m map[string]json.RawMessage, now time.Time) (Credential, error) {
	access, ok := rawString(m, "access_token")
	if !ok || access == "" {
		return Credential{}, fmt.Errorf("%w: no access_token", ErrLoginRefused)
	}
	refresh, ok := rawString(m, "refresh_token")
	if !ok || refresh == "" {
		return Credential{}, fmt.Errorf("%w: no refresh_token; a login without one cannot be renewed", ErrLoginRefused)
	}
	c := Credential{AccessToken: access, RefreshToken: refresh}
	if v, ok := rawString(m, "token_type"); ok {
		c.TokenType = v
	}
	if raw, ok := m["scope"]; ok && string(raw) != "null" {
		// A present scope is a claim about what the grant can do, so it has to
		// be a string that includes inference. Absent is different: Hermes wrote
		// files before the field existed, and a grant without it is not lying.
		// JSON null is the absent spelling, in this path and in Parse alike.
		v, isString := rawString(m, "scope")
		if !isString {
			return Credential{}, fmt.Errorf("%w: scope is present but not a string", ErrLoginRefused)
		}
		c.Scope, c.ScopePresent = v, true
	}
	expiresAt, err := loginExpiry(m, access, now)
	if err != nil {
		return Credential{}, err
	}
	c.ExpiresAt = expiresAt
	c.ObtainedAt = now
	// expires_in is derived from the expiry, never copied beside it: a grant
	// that carries both expires_at and expires_in can disagree, and a file whose
	// two fields disagree is one Hermes's readers resolve differently.
	c.ExpiresIn = int64(expiresAt.Sub(now).Round(time.Second) / time.Second)
	if err := c.checkLoginGrant(); err != nil {
		return Credential{}, err
	}
	return c, nil
}

// rawString reads a JSON string member; a non-string is absent, because a number
// or an object in a token field is a malformed grant, not a value.
func rawString(m map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := m[key]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// checkLoginGrant refuses what cannot serve: no refresh token, no expiry, or a
// scope that does not include inference.
func (c Credential) checkLoginGrant() error {
	if c.RefreshToken == "" {
		return fmt.Errorf("%w: no refresh_token; a login without one cannot be renewed", ErrLoginRefused)
	}
	if c.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: no expiry in the grant", ErrLoginRefused)
	}
	if c.ScopePresent && !hasScope(c.Scope, LoginScope) {
		return fmt.Errorf("%w: scope %q does not include %s", ErrLoginRefused, c.Scope, LoginScope)
	}
	return nil
}

func hasScope(scope, want string) bool {
	for _, field := range strings.Fields(scope) {
		if field == want {
			return true
		}
	}
	return false
}

// looksLikeAuthDocument reports whether the paste is an auth.json rather than a
// token object. The key, not a heuristic on the fields: a token object and the
// `providers.nous` entry share every name, so a document carrying both read as a
// token object would refuse a grant that is one.
func looksLikeAuthDocument(data []byte) bool {
	var probe struct {
		Providers *struct{} `json:"providers"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return false
	}
	return probe.Providers != nil
}

// loginExpiry is expires_at, else the JWT's exp, else now+expires_in.
func loginExpiry(m map[string]json.RawMessage, access string, now time.Time) (time.Time, error) {
	if raw, ok := m["expires_at"]; ok {
		t, claimed, err := expiryValue(raw)
		if err != nil {
			return time.Time{}, err
		}
		if claimed {
			return t, nil
		}
	}
	if exp, ok := jwtExpiry(access); ok {
		return exp, nil
	}
	if secs, ok := ttlField(m, "expires_in"); ok {
		return now.Add(time.Duration(secs) * time.Second), nil
	}
	return time.Time{}, fmt.Errorf("%w: no expires_at, no JWT exp, and no expires_in", ErrLoginRefused)
}

// expiryValue reads expires_at in either encoding Parse accepts: RFC 3339, or
// unix seconds. claimed is false for a JSON null, which is the absent spelling in
// both shapes: a document written by a tool that serialises a missing time as
// null still has a usable JWT exp or expires_in behind it.
func expiryValue(raw json.RawMessage) (t time.Time, claimed bool, err error) {
	if string(raw) == "null" {
		return time.Time{}, false, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return time.Time{}, true, fmt.Errorf("%w: expires_at is empty", ErrLoginRefused)
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, true, fmt.Errorf("%w: expires_at %q is not RFC 3339: %v", ErrLoginRefused, s, err)
		}
		return t, true, nil
	}
	var secs int64
	if err := json.Unmarshal(raw, &secs); err == nil {
		return time.Unix(secs, 0).UTC(), true, nil
	}
	return time.Time{}, true, fmt.Errorf("%w: expires_at is neither RFC 3339 nor unix seconds", ErrLoginRefused)
}

// maxTTLSeconds bounds a grant's lifetime. time.Duration counts nanoseconds in
// an int64, so a portal answer of 10^10 seconds would overflow the multiplication
// into the past and store an expiry that is already spent. No credential lives a
// century, so anything above that is a malformed grant, not a long one.
const maxTTLSeconds = int64(100 * 365 * 24 * 60 * 60)

// ttlField accepts a number or a numeric string. The portal has sent expires_in
// both ways, which is why refresh.go has coerceTTL; a login that accepted only
// one spelling would fail the whole flow on the other. A non-finite, nonpositive,
// or unrepresentable value is absent, so the caller refuses instead of storing an
// overflowed expiry.
func ttlField(m map[string]json.RawMessage, key string) (int64, bool) {
	raw, ok := m[key]
	if !ok {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, false
		}
		parsed, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		f = parsed
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > float64(maxTTLSeconds) {
		return 0, false
	}
	return int64(f), true
}

func unmarshalObject(data []byte, v any) error {
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%w: %v", ErrLoginRefused, err)
	}
	return nil
}

// StoreLogin writes a login's credential to the authority and returns it as
// stored, epoch included.
//
// The lock is the authority's own, because a login and a refresh are two writers
// of one file even though only one of them can spend a token. The epoch is the
// existing one plus one, or 1 when the file carries none: Write refuses zero, and
// a login must still be monotonic over a Hermes-era file. When there is no
// authority at all, Create is the only way to make one.
//
// The witness is consulted before the write and replaced after it.
//
// Consulted for two things, neither of which is an epoch comparison. First, it
// must be readable: the repair this function promises is the replacement, so a
// witness it cannot parse stops the login before the authority is durable.
// Second, the grant's refresh token must differ from the one the authority
// already carries: pasting the file's own token back is not a login, and storing
// it would raise the epoch while the chain stayed spent. The epoch itself is
// assigned below, from the existing file, and the lower-epoch refusal stays in
// the refresh path, where a restore has to be caught before a POST.
//
// Replaced, because that replacement is the repair path. A witness outside the
// authority is the only thing that can refuse a restored `.bak`, and it is keyed
// on the epoch, so a login over a restored file (authority at 1, witness at 5)
// would otherwise store epoch 2 and still be refused forever: the next refresh
// compares 2 against 5 and never reaches the chain check that would let a new
// login through. A login is a deliberate replacement of the credential, so it is
// also the one writer allowed to reset the witness to the new chain.
//
// stateDir must be the directory the daemon uses for its journal and witness; a
// login that wrote a witness somewhere else would leave the repair invisible.
func StoreLogin(authPath, stateDir string, c Credential, wait time.Duration, now time.Time) (Credential, error) {
	if stateDir == "" {
		return Credential{}, errors.New("cred: no state directory; a login cannot record the witness the daemon reads")
	}
	// The lock lives beside the authority, so the directory has to exist before
	// the lock can be taken. A first login on a fresh machine is the one caller
	// that legitimately has neither.
	if err := os.MkdirAll(filepath.Dir(authPath), 0o700); err != nil {
		return Credential{}, fmt.Errorf("create %s: %w", filepath.Dir(authPath), err)
	}
	var stored Credential
	r := &Refresher{AuthPath: authPath, StateDir: stateDir}
	err := WithAuthLock(authPath, wait, func() error {
		c.ObtainedAt = now
		if c.ExpiresIn == 0 {
			c.ExpiresIn = int64(c.ExpiresAt.Sub(now).Round(time.Second) / time.Second)
		}
		// Before the write: the login's repair is the witness it replaces, so a
		// witness it cannot read has to stop it here, not after the authority is
		// durable. Refuse, because the bytes are the evidence of a restore.
		witness, hasWitness, err := r.readWitness()
		if err != nil {
			return err
		}
		// Every login is a new chain, even the repair of a witness for the same
		// refresh token after a move aside: a 401 admitted under the old login
		// must not be replayed under this one.
		chainID, err := newChainID()
		if err != nil {
			return fmt.Errorf("generate credential chain id: %w", err)
		}
		c.ChainID = chainID
		existing, err := Read(authPath)
		switch {
		case errors.Is(err, ErrAbsent):
			// Absent is two states: no file, or a file that carries no
			// providers.nous yet (another provider is common). Insert handles the
			// second and reports ErrAbsent for the first, which is a Create.
			//
			// With no authority to compare against, a stamped document that is
			// older than the witness is the same spent snapshot the epoch check
			// below catches when there is one: the daemon already applied a
			// higher epoch for a different chain, so this document predates it.
			// A document for the chain the witness names is not older — it is the
			// chain the witness blessed, and replacing the witness is the repair
			// this command exists for.
			if hasWitness && c.EpochSet && c.Epoch < witness.Epoch &&
				Fingerprint(c.RefreshToken) != witness.Fingerprint {
				return fmt.Errorf("%w: the pasted document is epoch %d, older than the %d the daemon already applied; it is a spent snapshot, not a login", ErrEpochRegressed, c.Epoch, witness.Epoch)
			}
			// For the chain the witness names, the repair continues that counter
			// rather than restarting it. Resetting to 1 would lower the witness,
			// and this chain's older snapshots — refused before the repair — would
			// boot again. A different chain, or no witness, starts at 1 because
			// there is no epoch to continue. The bound keeps a corrupt witness
			// from overflowing the arithmetic and writing a negative epoch.
			c.Epoch, c.EpochSet = 1, true
			if hasWitness && witness.Fingerprint == Fingerprint(c.RefreshToken) {
				switch {
				case witness.Epoch < 1:
					// Nothing to continue.
				case witness.Epoch >= math.MaxInt64-1:
					// A stored credential must leave its next refresh one epoch
					// to write. Continuing past that would store a counter that
					// cannot advance, and the refresh would refuse forever.
					return fmt.Errorf("%w: the witness is at epoch %d", ErrEpochExhausted, witness.Epoch)
				default:
					c.Epoch = witness.Epoch + 1
				}
			}
			insErr := Insert(authPath, c)
			if errors.Is(insErr, ErrAbsent) {
				insErr = Create(authPath, c)
			}
			if insErr != nil {
				return insErr
			}
		case err != nil:
			// Unreadable is unknown, and overwriting it destroys the evidence.
			return fmt.Errorf("%w: %v", ErrUnknown, err)
		default:
			if c.RefreshToken == existing.RefreshToken {
				// Pasting the file's own token back is not a login: the epoch would
				// rise while the chain did not, and every later refresh would post a
				// token the portal has already spent.
				return fmt.Errorf("%w: the grant carries the refresh token the authority already has; a login must mint a new chain", ErrLoginRefused)
			}
			// A pasted document stamped with an older epoch is a snapshot: the
			// `.bak` Write keeps, or a backup a human saved. Its token was spent
			// by the refresh that produced the current one, so storing it would
			// raise the epoch, make the witness name a spent chain, and have the
			// next refresh post it and revoke what is left.
			if c.EpochSet && c.Epoch < existing.Epoch {
				return fmt.Errorf("%w: the pasted document is epoch %d, older than the authority's %d; it is a spent snapshot, not a login", ErrEpochRegressed, c.Epoch, existing.Epoch)
			}
			// The next epoch must be one a later refresh can advance past, or the
			// addition below wraps and the store shows an operator a negative
			// epoch. Hand-edited state only, but refuse it here too.
			if existing.Epoch >= math.MaxInt64-1 {
				return fmt.Errorf("%w: the authority is at epoch %d", ErrEpochExhausted, existing.Epoch)
			}
			c.Epoch, c.EpochSet = existing.Epoch+1, true
			if err := Write(authPath, c); err != nil {
				return err
			}
		}
		stored = c
		// Inside the authority lock, and after the authority: a witness that named a
		// chain the file does not carry would refuse the file beside it, and a
		// refresh interleaved between the two writes would see the new authority
		// under the old witness and answer epoch_regressed for no reason.
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return fmt.Errorf("%w: create %s: %v", ErrStoredUnwitnessed, stateDir, err)
		}
		if err := r.replaceWitness(stored); err != nil {
			return fmt.Errorf("%w: %v", ErrStoredUnwitnessed, err)
		}
		// A login is a deliberate replacement of the grant: the old grant's
		// quarantine must not describe the new chain. A failure is reported
		// separately because an unreadable record would otherwise keep blocking
		// the new grant while login claimed success.
		if err := RemoveQuarantine(stateDir); err != nil {
			return fmt.Errorf("%w: %v", ErrStoredQuarantined, err)
		}
		return nil
	})
	if errors.Is(err, ErrStoredUnwitnessed) || errors.Is(err, ErrStoredQuarantined) {
		// The authority is real; the remaining repair is not. Report both.
		return stored, err
	}
	if err != nil {
		return Credential{}, err
	}
	return stored, nil
}
