// Package cred owns the Nous Portal credential: it reads the authority, and it
// is the only package permitted to redeem the refresh token.
//
// The rule that shapes this file: a failed read, parse, or type assertion is
// unknown, never empty. "I could not tell" must not become "there is nothing",
// because the next step for "nothing" is a login, and the next step for
// "unknown" is to stop and look.
package cred

import (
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
	ExpiresAt    time.Time
	Epoch        int64
}

// Read loads the credential from path (normally ~/.hermes/auth.json).
func Read(path string) (Credential, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Credential{}, fmt.Errorf("%w: %s does not exist", ErrAbsent, path)
	}
	if err != nil {
		return Credential{}, fmt.Errorf("%w: read %s: %v", ErrUnknown, path, err)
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
		return Credential{}, fmt.Errorf("%w: not a JSON object: %v", ErrUnknown, err)
	}
	if top == nil {
		return Credential{}, fmt.Errorf("%w: document is null", ErrUnknown)
	}
	rawProviders, ok := top["providers"]
	if !ok {
		return Credential{}, ErrAbsent
	}
	var providers map[string]json.RawMessage
	if err := json.Unmarshal(rawProviders, &providers); err != nil {
		return Credential{}, fmt.Errorf("%w: providers is not an object: %v", ErrUnknown, err)
	}
	if providers == nil {
		return Credential{}, fmt.Errorf("%w: providers is null", ErrUnknown)
	}
	rawNous, ok := providers["nous"]
	if !ok {
		return Credential{}, ErrAbsent
	}
	var nous map[string]json.RawMessage
	if err := json.Unmarshal(rawNous, &nous); err != nil {
		return Credential{}, fmt.Errorf("%w: providers.nous is not an object: %v", ErrUnknown, err)
	}

	access, err := requiredString(nous, "access_token")
	if err != nil {
		return Credential{}, err
	}
	refresh, err := requiredString(nous, "refresh_token")
	if err != nil {
		return Credential{}, err
	}
	expires, err := requiredString(nous, "expires_at")
	if err != nil {
		return Credential{}, err
	}
	expiresAt, err := time.Parse(time.RFC3339, expires)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: expires_at %q is not RFC 3339: %v", ErrUnknown, expires, err)
	}

	c := Credential{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresAt:    expiresAt,
	}
	if c.TokenType, _, err = optionalString(nous, "token_type"); err != nil {
		return Credential{}, err
	}
	if c.Scope, _, err = optionalString(nous, "scope"); err != nil {
		return Credential{}, err
	}
	if raw, ok := nous["credential_epoch"]; ok {
		if err := json.Unmarshal(raw, &c.Epoch); err != nil {
			return Credential{}, fmt.Errorf("%w: credential_epoch is not an integer: %v", ErrUnknown, err)
		}
		if c.Epoch < 0 {
			return Credential{}, fmt.Errorf("%w: credential_epoch %d is negative", ErrUnknown, c.Epoch)
		}
	}
	return c, nil
}

func requiredString(m map[string]json.RawMessage, key string) (string, error) {
	s, present, err := optionalString(m, key)
	if err != nil {
		return "", err
	}
	if !present || s == "" {
		return "", fmt.Errorf("%w: providers.nous.%s is missing or empty", ErrUnknown, key)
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
		return "", true, fmt.Errorf("%w: providers.nous.%s is not a string: %v", ErrUnknown, key, err)
	}
	return s, true, nil
}
