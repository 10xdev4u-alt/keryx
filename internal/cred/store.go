// Package cred owns the Nous Portal credential: it reads the authority, and it
// is the only package permitted to redeem the refresh token.
//
// The rule that shapes this file: a failed read, parse, or type assertion is
// unknown, never empty. "I could not tell" must not become "there is nothing",
// because the next step for "nothing" is a login, and the next step for
// "unknown" is to stop and look.
package cred

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

var (
	// ErrAbsent means the file or the provider entry genuinely is not there.
	ErrAbsent = errors.New("no credential")
	// ErrUnknown means the credential exists in some form but cannot be read
	// with confidence. Callers must not write, and must not re-login.
	ErrUnknown = errors.New("credential state unknown")
)

// Credential is the part of providers.nous this program acts on.
type Credential struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	Scope        string
	// ScopePresent reports whether the authority carried a `scope` at all. A
	// login refuses a present scope that lacks inference; an absent one is
	// allowed, because Hermes wrote files before the field existed.
	ScopePresent bool
	ExpiresAt    time.Time
	Epoch        int64
	// ObtainedAt and ExpiresIn are what Hermes writes beside expires_at when it
	// refreshes. They are write-only here: Parse does not read them back, so a
	// zero value means "not written this time" and a restore cannot invent a
	// timestamp it never had.
	ObtainedAt time.Time
	ExpiresIn  int64
	// EpochSet reports whether the file carried a credential_epoch at all.
	// Absent is not the same as zero: a pre-keryx file has no epoch, and a
	// journal cannot be older than the first epoch written.
	EpochSet bool
	// ChainID is the opaque identity of the login chain this credential belongs
	// to. A refresh rotation keeps it; StoreLogin mints a new one. It lives in
	// the authority so it is written atomically with the tokens it identifies.
	// An empty ChainID is a legacy (or Hermes-relogin) file whose chain is
	// unknown; callers fail closed when a 401 would otherwise adopt a changed
	// token from it.
	ChainID string
}

// TokenHandle is one access token together with the opaque identity of the login
// chain it was read from. Serving builds it from the credential; the refresher
// takes it back so a 401 is only recovered within the same chain.
type TokenHandle struct {
	Token   string
	ChainID string
}

// Handle returns the access-token handle for c.
func (c Credential) Handle() TokenHandle {
	return TokenHandle{Token: c.AccessToken, ChainID: c.ChainID}
}

// Read loads the credential from path (normally ~/.hermes/auth.json).
func Read(path string) (Credential, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Credential{}, fmt.Errorf("%w: %s does not exist", ErrAbsent, path)
	}
	if err != nil {
		return Credential{}, unknownf("read %s: %v", path, err)
	}
	c, err := Parse(data)
	if err != nil {
		return Credential{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse extracts providers.nous from an auth.json document.
//
// A file that is valid JSON but has no providers.nous is absent. A file whose
// providers is the wrong shape, or whose nous entry is missing a required
// field, is unknown: it may be truncated, corrupted, or from another version,
// and none of those is safe to treat as "no credential".
func Parse(data []byte) (Credential, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return Credential{}, unknownf("not a JSON object: %v", err)
	}
	if top == nil {
		return Credential{}, unknownf("document is null")
	}
	rawProviders, ok := top["providers"]
	if !ok {
		return Credential{}, fmt.Errorf("%w: no providers key", ErrAbsent)
	}
	var providers map[string]json.RawMessage
	if err := json.Unmarshal(rawProviders, &providers); err != nil {
		return Credential{}, unknownf("providers is not an object: %v", err)
	}
	if providers == nil {
		return Credential{}, unknownf("providers is null")
	}
	rawNous, ok := providers["nous"]
	if !ok {
		return Credential{}, fmt.Errorf("%w: no providers.nous entry", ErrAbsent)
	}
	var nous map[string]json.RawMessage
	if err := json.Unmarshal(rawNous, &nous); err != nil {
		return Credential{}, unknownf("providers.nous is not an object: %v", err)
	}
	if nous == nil {
		return Credential{}, unknownf("providers.nous is null")
	}

	access, err := requiredString(nous, "access_token")
	if err != nil {
		return Credential{}, err
	}
	refresh, err := requiredString(nous, "refresh_token")
	if err != nil {
		return Credential{}, err
	}
	rawExpiry, ok := nous["expires_at"]
	if !ok {
		return Credential{}, unknownf("providers.nous.expires_at is missing")
	}
	expiresAt, err := parseExpiry(rawExpiry)
	if err != nil {
		return Credential{}, err
	}

	c := Credential{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresAt:    expiresAt,
	}
	if c.TokenType, _, err = optionalString(nous, "token_type"); err != nil {
		return Credential{}, err
	}
	// A JSON null is absent, not a claim of nothing: it is the canonical way a
	// writer says the field has no value. An empty string is different and stays
	// present, because it claims a scope list that happens to be empty.
	if raw, ok := nous["scope"]; ok && string(raw) != "null" {
		if c.Scope, c.ScopePresent, err = optionalString(nous, "scope"); err != nil {
			return Credential{}, err
		}
	}
	if raw, ok := nous["credential_epoch"]; ok {
		var epoch *int64 // a pointer rejects an explicit null, which unmarshals to 0
		if err := json.Unmarshal(raw, &epoch); err != nil || epoch == nil {
			return Credential{}, unknownf("providers.nous.credential_epoch is not an integer")
		}
		if *epoch < 0 {
			return Credential{}, unknownf("providers.nous.credential_epoch %d is negative", *epoch)
		}
		c.Epoch = *epoch
		c.EpochSet = true
	}
	if raw, ok := nous["credential_chain"]; ok {
		var chain string
		if err := json.Unmarshal(raw, &chain); err != nil || chain == "" {
			return Credential{}, unknownf("providers.nous.credential_chain is not a non-empty string")
		}
		c.ChainID = chain
	}
	return c, nil
}

// newChainID mints the opaque identity of one login chain. It is random rather
// than derived from a token: a peer rotation changes the tokens but must keep
// the chain, and a new login must start a different one, neither of which a
// token hash can promise.
func newChainID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "chain-" + hex.EncodeToString(b[:]), nil
}

// parseExpiry accepts both encodings Hermes has used or may use: an RFC 3339
// string and unix seconds. Refusing the numeric form would turn a valid
// credential into unknown, which the contract treats the same as corrupt.
func parseExpiry(raw json.RawMessage) (time.Time, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return time.Time{}, unknownf("providers.nous.expires_at is empty")
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, unknownf("providers.nous.expires_at %q is not RFC 3339: %v", s, err)
		}
		return t, nil
	}
	var secs int64
	if err := json.Unmarshal(raw, &secs); err == nil {
		return time.Unix(secs, 0).UTC(), nil
	}
	return time.Time{}, unknownf("providers.nous.expires_at is neither RFC 3339 nor unix seconds")
}

func requiredString(m map[string]json.RawMessage, key string) (string, error) {
	s, present, err := optionalString(m, key)
	if err != nil {
		return "", err
	}
	if !present || s == "" {
		return "", unknownf("providers.nous.%s is missing or empty", key)
	}
	return s, nil
}

func optionalString(m map[string]json.RawMessage, key string) (string, bool, error) {
	raw, ok := m[key]
	if !ok {
		return "", false, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", true, unknownf("providers.nous.%s is not a string: %v", key, err)
	}
	return s, true, nil
}

// unknownf wraps ErrUnknown with the safe next action. The safe action is the
// opposite of the obvious one, so it belongs in the error, not only in the
// runbook: inspect the authority; do not log in, do not overwrite it.
func unknownf(format string, args ...any) error {
	return fmt.Errorf("%w: %s — inspect the authority and do not log in or overwrite it",
		ErrUnknown, fmt.Sprintf(format, args...))
}
