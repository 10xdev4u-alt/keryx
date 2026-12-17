package cred

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// jwtWithExp builds an unsigned token with one claim. The store never verifies a
// signature (it has no key and the portal is the only issuer), so a test token is
// header.claims. — the shape is all that matters.
func jwtWithExp(exp time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d,"scope":"inference:invoke"}`, exp.Unix())))
	return header + "." + claims + "."
}

func TestParseLoginGrantTakesTheExpiryFromTheJWT(t *testing.T) {
	now := testNow()
	exp := now.Add(time.Hour)
	data := fmt.Sprintf(`{"access_token":%q,"refresh_token":"refresh-1","token_type":"Bearer","scope":"inference:invoke","expires_in":3600}`,
		jwtWithExp(exp))

	c, err := ParseLoginGrant([]byte(data), now)
	if err != nil {
		t.Fatal(err)
	}
	if !c.ExpiresAt.Equal(exp) {
		t.Fatalf("ExpiresAt = %s, want the JWT exp %s; a login that guessed would store a lifetime the portal never granted", c.ExpiresAt, exp)
	}
	if c.Scope != "inference:invoke" {
		t.Fatalf("Scope = %q, want inference:invoke", c.Scope)
	}
	if c.ExpiresIn != 3600 {
		t.Fatalf("ExpiresIn = %d, want the portal's 3600", c.ExpiresIn)
	}
}

func TestParseLoginGrantPrefersExpiresAtOverTheJWT(t *testing.T) {
	now := testNow()
	exp := now.Add(2 * time.Hour)
	data := fmt.Sprintf(`{"access_token":%q,"refresh_token":"r","expires_at":%q}`,
		jwtWithExp(now.Add(time.Hour)), exp.Format(time.RFC3339))

	c, err := ParseLoginGrant([]byte(data), now)
	if err != nil {
		t.Fatal(err)
	}
	if !c.ExpiresAt.Equal(exp) {
		t.Fatalf("ExpiresAt = %s, want expires_at %s: the field is what Hermes reads", c.ExpiresAt, exp)
	}
	// No expires_in in the body: the lifetime is what expires_at grants, not
	// what the JWT's exp happens to say.
	if c.ExpiresIn != 7200 {
		t.Fatalf("ExpiresIn = %d, want 7200", c.ExpiresIn)
	}
}

func TestParseLoginGrantFallsBackToExpiresIn(t *testing.T) {
	now := testNow()
	data := `{"access_token":"opaque","refresh_token":"r","expires_in":1200}`
	c, err := ParseLoginGrant([]byte(data), now)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(20 * time.Minute); !c.ExpiresAt.Equal(want) {
		t.Fatalf("ExpiresAt = %s, want %s", c.ExpiresAt, want)
	}
}

func TestParseLoginGrantAcceptsAWholeAuthority(t *testing.T) {
	now := testNow()
	exp := now.Add(time.Hour)
	dir := t.TempDir()
	path := writeAuth(t, dir, jwtWithExp(exp), "refresh-1", exp, 0)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseLoginGrant(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessToken == "" || c.RefreshToken != "refresh-1" {
		t.Fatalf("credential = %+v, want the document's tokens", c)
	}
}

func TestParseLoginGrantRefusesWhatCannotServe(t *testing.T) {
	now := testNow()
	jwt := jwtWithExp(now.Add(time.Hour))
	cases := map[string]string{
		"no refresh token":      fmt.Sprintf(`{"access_token":%q,"expires_in":3600}`, jwt),
		"no access token":       `{"refresh_token":"r","expires_in":3600}`,
		"no expiry anywhere":    `{"access_token":"opaque","refresh_token":"r"}`,
		"not JSON":              `{`,
		"expiry is not RFC3339": `{"access_token":"a","refresh_token":"r","expires_at":"tomorrow"}`,
		"wrong scope":           fmt.Sprintf(`{"access_token":%q,"refresh_token":"r","expires_in":3600,"scope":"inference:admin"}`, jwt),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseLoginGrant([]byte(data), now)
			if err == nil {
				t.Fatal("accepted a grant that cannot serve")
			}
			if !errors.Is(err, ErrLoginRefused) {
				t.Fatalf("err = %v, want ErrLoginRefused", err)
			}
		})
	}
}

func TestStoreLoginCreatesTheAuthorityAndItsDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	auth := filepath.Join(home, ".hermes", "auth.json")
	now := testNow()
	exp := now.Add(time.Hour)
	c := Credential{
		AccessToken:  jwtWithExp(exp),
		RefreshToken: "refresh-1",
		TokenType:    "Bearer",
		Scope:        LoginScope,
		ExpiresAt:    exp,
	}

	stored, err := StoreLogin(auth, c, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Epoch != 1 {
		t.Fatalf("epoch = %d, want 1 for a file that did not exist", stored.Epoch)
	}
	info, err := os.Stat(auth)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}

	var doc struct {
		Providers map[string]json.RawMessage `json:"providers"`
	}
	raw, _ := os.ReadFile(auth)
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var nous struct {
		AccessToken  string `json:"access_token"`
		AgentKey     string `json:"agent_key"`
		RefreshToken string `json:"refresh_token"`
		ExpiresAt    string `json:"expires_at"`
		Epoch        int64  `json:"credential_epoch"`
	}
	if err := json.Unmarshal(doc.Providers["nous"], &nous); err != nil {
		t.Fatal(err)
	}
	if nous.AgentKey != nous.AccessToken {
		t.Fatalf("agent_key = %q, access_token = %q: the mirror Hermes and OpenCode read must agree", nous.AgentKey, nous.AccessToken)
	}
	if want := exp.UTC().Format(time.RFC3339); nous.ExpiresAt != want {
		t.Fatalf("expires_at = %q, want %q (the JWT's exp)", nous.ExpiresAt, want)
	}
	if nous.Epoch != 1 {
		t.Fatalf("credential_epoch = %d, want 1", nous.Epoch)
	}
}

func TestStoreLoginIsTheNextEpochAndKeepsTheBackup(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	before, _ := os.ReadFile(auth)

	now := testNow()
	c := Credential{AccessToken: jwtWithExp(now.Add(time.Hour)), RefreshToken: "new-refresh", ExpiresAt: now.Add(time.Hour)}
	stored, err := StoreLogin(auth, c, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Epoch != 4 {
		t.Fatalf("epoch = %d, want 4: a login is the next epoch, never a reset", stored.Epoch)
	}
	backup, err := os.ReadFile(auth + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != string(before) {
		t.Fatal(".bak is not the pre-login authority byte for byte")
	}
}

func TestStoreLoginRefusesAnUnreadableAuthority(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(auth, []byte(`{"providers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := testNow()
	c := Credential{AccessToken: "a", RefreshToken: "r", ExpiresAt: now.Add(time.Hour)}

	_, err := StoreLogin(auth, c, 0, now)
	if !errors.Is(err, ErrUnknown) {
		t.Fatalf("err = %v, want ErrUnknown: a half-written file is evidence, not a base", err)
	}
	raw, _ := os.ReadFile(auth)
	if string(raw) != `{"providers":` {
		t.Fatalf("the unreadable file was changed: %q", raw)
	}
}

func TestStoreLoginWaitsOnTheAuthorityLock(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	lock, err := acquireLock(AuthLockPath(auth), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.release()

	now := testNow()
	c := Credential{AccessToken: "a", RefreshToken: "r", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, c, 0, now); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked", err)
	}
	if _, err := os.Stat(auth); !os.IsNotExist(err) {
		t.Fatal("a login that could not take the lock wrote the authority anyway")
	}
}

func TestHasScope(t *testing.T) {
	for scope, want := range map[string]bool{
		"inference:invoke":                true,
		"inference:invoke offline_access": true,
		"offline_access inference:invoke": true,
		"inference:invoke:extra":          false,
		"":                                false,
		"inference":                       false,
	} {
		if got := hasScope(scope, LoginScope); got != want {
			t.Errorf("hasScope(%q) = %v, want %v", scope, got, want)
		}
	}
}

func TestLooksLikeAuthDocumentIsDecidedByTheProvidersKey(t *testing.T) {
	if !looksLikeAuthDocument([]byte(`{"providers":{},"access_token":"a"}`)) {
		t.Fatal("a document with providers was not recognised")
	}
	if looksLikeAuthDocument([]byte(`{"access_token":"a","refresh_token":"r"}`)) {
		t.Fatal("a token object was taken for a whole authority; its other keys would be dropped")
	}
	if looksLikeAuthDocument([]byte(`not json`)) {
		t.Fatal("invalid JSON was taken for a document")
	}
	if !strings.Contains(ErrLoginRefused.Error(), "login grant") {
		t.Fatalf("ErrLoginRefused = %q, want a readable message", ErrLoginRefused)
	}
}
