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
// not be. The credential is real; the repair of a restored authority is not, and
// the next refresh will report epoch_regressed until the witness is writable and
// a login runs again. It is reported separately so a caller never says "the
// authority was not changed" about a login that did change it.
var ErrStoredUnwitnessed = errors.New("credential stored, but the witness could not be written")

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
		c, err := Parse(data)
		if err != nil {
			return Credential{}, err
		}
		if err := c.checkLoginGrant(); err != nil {
			return Credential{}, err
		}
		return c, nil
	}

	var body map[string]any
	if err := unmarshalObject(data, &body); err != nil {
		return Credential{}, err
	}
	access, ok := stringField(body, "access_token")
	if !ok || access == "" {
		return Credential{}, fmt.Errorf("%w: no access_token", ErrLoginRefused)
	}
	refresh, ok := stringField(body, "refresh_token")
	if !ok || refresh == "" {
		return Credential{}, fmt.Errorf("%w: no refresh_token; a login without one cannot be renewed", ErrLoginRefused)
	}
	c := Credential{AccessToken: access, RefreshToken: refresh}
	if v, ok := stringField(body, "token_type"); ok {
		c.TokenType = v
	}
	if raw, ok := body["scope"]; ok && raw != nil {
		// A present scope is a claim about what the grant can do, so it has to
		// be a string that includes inference. Absent is different: Hermes wrote
		// files before the field existed, and a grant without it is not lying.
		// JSON null is the absent spelling, in this path and in Parse alike.
		v, isString := raw.(string)
		if !isString {
			return Credential{}, fmt.Errorf("%w: scope is present but not a string", ErrLoginRefused)
		}
		c.Scope, c.ScopePresent = v, true
	}
	expiresAt, err := loginExpiry(body, access, now)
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
func loginExpiry(body map[string]any, access string, now time.Time) (time.Time, error) {
	if raw, ok := body["expires_at"]; ok {
		if s, ok := raw.(string); ok && s != "" {
			t, err := time.Parse(time.RFC3339, s)
			if err != nil {
				return time.Time{}, fmt.Errorf("%w: expires_at %q is not RFC 3339: %v", ErrLoginRefused, s, err)
			}
			return t, nil
		}
	}
	if exp, ok := jwtExpiry(access); ok {
		return exp, nil
	}
	if secs, ok := ttlField(body, "expires_in"); ok {
		return now.Add(time.Duration(secs) * time.Second), nil
	}
	return time.Time{}, fmt.Errorf("%w: no expires_at, no JWT exp, and no expires_in", ErrLoginRefused)
}

// stringField reads a JSON string member; a non-string is absent, because a
// number or an object in a token field is a malformed grant, not a value.
func stringField(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// ttlField accepts a number or a numeric string. The portal has sent expires_in
// both ways, which is why refresh.go has coerceTTL; a login that accepted only
// one spelling would fail the whole flow on the other.
func ttlField(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if n > 0 {
			return int64(n), true
		}
	case string:
		if secs, err := strconv.ParseFloat(n, 64); err == nil && secs > 0 {
			return int64(secs), true
		}
	}
	return 0, false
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
		if err := r.checkWitnessReadable(); err != nil {
			return err
		}
		existing, err := Read(authPath)
		switch {
		case errors.Is(err, ErrAbsent):
			// Absent is two states: no file, or a file that carries no
			// providers.nous yet (another provider is common). Insert handles the
			// second and reports ErrAbsent for the first, which is a Create.
			c.Epoch, c.EpochSet = 1, true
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
		if err := r.recordHighWater(stored); err != nil {
			return fmt.Errorf("%w: %v", ErrStoredUnwitnessed, err)
		}
		return nil
	})
	if errors.Is(err, ErrStoredUnwitnessed) {
		// The authority is real; the repair is not. Report both.
		return stored, err
	}
	if err != nil {
		return Credential{}, err
	}
	return stored, nil
}
