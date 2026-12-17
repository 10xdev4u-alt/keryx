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
	if v, ok := stringField(body, "scope"); ok {
		c.Scope = v
	}
	expiresAt, err := loginExpiry(body, access, now)
	if err != nil {
		return Credential{}, err
	}
	c.ExpiresAt = expiresAt
	c.ObtainedAt = now
	if secs, ok := numberField(body, "expires_in"); ok && secs > 0 {
		c.ExpiresIn = int64(secs)
	} else {
		c.ExpiresIn = int64(expiresAt.Sub(now).Round(time.Second) / time.Second)
	}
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
	if c.Scope != "" && !hasScope(c.Scope, LoginScope) {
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
// `providers.nous` entry share every name, and guessing wrong on a document with
// both would drop the rest of the file.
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
	if secs, ok := numberField(body, "expires_in"); ok && secs > 0 {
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

func numberField(m map[string]any, key string) (float64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	n, ok := v.(float64)
	return n, ok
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
// The witness is not touched here. It lives in the daemon's state directory,
// which a login does not know, and the next refresh records the new chain before
// it applies anything; a login must not invent a state directory to write one.
func StoreLogin(authPath string, c Credential, wait time.Duration, now time.Time) (Credential, error) {
	// The lock lives beside the authority, so the directory has to exist before
	// the lock can be taken. A first login on a fresh machine is the one caller
	// that legitimately has neither.
	if err := os.MkdirAll(filepath.Dir(authPath), 0o700); err != nil {
		return Credential{}, fmt.Errorf("create %s: %w", filepath.Dir(authPath), err)
	}
	var stored Credential
	err := WithAuthLock(authPath, wait, func() error {
		c.ObtainedAt = now
		if c.ExpiresIn == 0 {
			c.ExpiresIn = int64(c.ExpiresAt.Sub(now).Round(time.Second) / time.Second)
		}
		existing, err := Read(authPath)
		switch {
		case errors.Is(err, ErrAbsent):
			c.Epoch = 1
			if err := Create(authPath, c); err != nil {
				return err
			}
		case err != nil:
			// Unreadable is unknown, and overwriting it destroys the evidence.
			return fmt.Errorf("%w: %v", ErrUnknown, err)
		default:
			c.Epoch = existing.Epoch + 1
			if err := Write(authPath, c); err != nil {
				return err
			}
		}
		stored = c
		return nil
	})
	if err != nil {
		return Credential{}, err
	}
	return stored, nil
}
