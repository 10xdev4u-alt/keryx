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
	// expires_in disagrees with expires_at on purpose: the file must carry one
	// lifetime, and expires_at is the field Hermes reads.
	data := fmt.Sprintf(`{"access_token":%q,"refresh_token":"r","expires_at":%q,"expires_in":3600}`,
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

func TestParseLoginGrantAcceptsExpiresInAsAString(t *testing.T) {
	now := testNow()
	// The portal has sent expires_in both ways; refresh.go has coerceTTL for the
	// same reason. A login that took only one spelling would fail the whole flow.
	c, err := ParseLoginGrant([]byte(`{"access_token":"opaque","refresh_token":"r","expires_in":"3600"}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if c.ExpiresIn != 3600 {
		t.Fatalf("ExpiresIn = %d, want 3600", c.ExpiresIn)
	}
	if want := now.Add(time.Hour); !c.ExpiresAt.Equal(want) {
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
		"empty scope":           fmt.Sprintf(`{"access_token":%q,"refresh_token":"r","expires_in":3600,"scope":""}`, jwt),
		"numeric scope":         fmt.Sprintf(`{"access_token":%q,"refresh_token":"r","expires_in":3600,"scope":123}`, jwt),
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
	state := filepath.Join(home, ".local", "state", "keryx")
	now := testNow()
	exp := now.Add(time.Hour)
	c := Credential{
		AccessToken:  jwtWithExp(exp),
		RefreshToken: "refresh-1",
		TokenType:    "Bearer",
		Scope:        LoginScope,
		ExpiresAt:    exp,
	}

	stored, err := StoreLogin(auth, state, c, 0, now)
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

	witness := readWitness(t, state)
	if witness.Epoch != 1 || witness.Fingerprint != Fingerprint("refresh-1") {
		t.Fatalf("witness = %+v, want epoch 1 for the new chain", witness)
	}
}

// TestParseLoginGrantAcceptsAnAbsentScope separates absence from a present
// claim: Hermes wrote files before `scope` existed, and such a grant is not
// lying about what it can do.
func TestParseLoginGrantAcceptsAnAbsentScope(t *testing.T) {
	now := testNow()
	for name, body := range map[string]string{
		"absent": `{"access_token":"opaque","refresh_token":"r","expires_in":3600}`,
		"null":   `{"access_token":"opaque","refresh_token":"r","expires_in":3600,"scope":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			c, err := ParseLoginGrant([]byte(body), now)
			if err != nil {
				t.Fatal(err)
			}
			if c.ScopePresent {
				t.Fatalf("ScopePresent = true for a grant whose scope is %s", name)
			}
		})
	}
}

// TestParseLoginGrantRefusesAWholeAuthorityWithAnEmptyScope covers the other
// shape: the rule is about a present claim, not about the bare-token parser.
// TestParseLoginGrantAcceptsAWholeAuthorityWithANullScope: null is the absent
// spelling in both shapes, while an empty string is a present, empty claim.
func TestParseLoginGrantAcceptsAWholeAuthorityWithANullScope(t *testing.T) {
	now := testNow()
	doc := fmt.Sprintf(`{"providers":{"nous":{"access_token":%q,"refresh_token":"r","scope":null,"expires_at":%q}}}`,
		jwtWithExp(now.Add(time.Hour)), now.Add(time.Hour).Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(doc), now)
	if err != nil {
		t.Fatal(err)
	}
	if c.ScopePresent {
		t.Fatal("ScopePresent = true for a null scope: null is the absent spelling")
	}
}

func TestParseLoginGrantRefusesAWholeAuthorityWithAnEmptyScope(t *testing.T) {
	now := testNow()
	doc := fmt.Sprintf(`{"providers":{"nous":{"access_token":%q,"refresh_token":"r","scope":"","expires_at":%q}}}`,
		jwtWithExp(now.Add(time.Hour)), now.Add(time.Hour).Format(time.RFC3339))
	_, err := ParseLoginGrant([]byte(doc), now)
	if !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("err = %v, want ErrLoginRefused: a present scope that is empty promises nothing", err)
	}
}

func TestStoreLoginIsTheNextEpochAndKeepsTheBackup(t *testing.T) {
	dir := t.TempDir()
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	before, _ := os.ReadFile(auth)

	now := testNow()
	c := Credential{AccessToken: jwtWithExp(now.Add(time.Hour)), RefreshToken: "new-refresh", ExpiresAt: now.Add(time.Hour)}
	stored, err := StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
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

// TestStoreLoginAddsNousToADocumentThatCarriesAnotherProvider: the runbook
// sends a human to login when auth.json exists but has no nous entry, so a file
// with only another provider has to be a base, not a refusal.
func TestStoreLoginAddsNousToADocumentThatCarriesAnotherProvider(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	state := filepath.Join(dir, "state")
	old := `{
  "version": 3,
  "providers": {"openai": {"access_token": "keep-me", "note": "must survive"}},
  "active_provider": "openai"
}`
	if err := os.WriteFile(auth, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	now := testNow()
	c := Credential{AccessToken: "fresh-access", RefreshToken: "fresh-refresh", ExpiresAt: now.Add(time.Hour)}
	stored, err := StoreLogin(auth, state, c, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Epoch != 1 {
		t.Fatalf("epoch = %d, want 1: a document with no nous has no epoch to raise", stored.Epoch)
	}

	var doc struct {
		Version        int                        `json:"version"`
		ActiveProvider string                     `json:"active_provider"`
		Providers      map[string]json.RawMessage `json:"providers"`
	}
	raw, _ := os.ReadFile(auth)
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != 3 {
		t.Fatalf("version = %d, want the document's 3", doc.Version)
	}
	if doc.ActiveProvider != "nous" {
		t.Fatalf("active_provider = %q, want nous: the boot contract selects by it", doc.ActiveProvider)
	}
	var openai struct {
		AccessToken string `json:"access_token"`
		Note        string `json:"note"`
	}
	if err := json.Unmarshal(doc.Providers["openai"], &openai); err != nil {
		t.Fatalf("the other provider is no longer an object: %v", err)
	}
	// The renderer re-indents, so the check is content: every key it did not own
	// kept its value.
	if openai.AccessToken != "keep-me" || openai.Note != "must survive" {
		t.Fatalf("the other provider changed: %+v", openai)
	}
	var nous struct {
		RefreshToken string `json:"refresh_token"`
		Epoch        int64  `json:"credential_epoch"`
	}
	if err := json.Unmarshal(doc.Providers["nous"], &nous); err != nil {
		t.Fatalf("no providers.nous after the login: %v", err)
	}
	if nous.RefreshToken != "fresh-refresh" || nous.Epoch != 1 {
		t.Fatalf("nous = %+v, want the new chain at epoch 1", nous)
	}
	backup, _ := os.ReadFile(auth + ".bak")
	if string(backup) != old {
		t.Fatal(".bak is not the document the login added to, byte for byte")
	}
}

// TestStoreLoginRefusesADocumentWithoutProviders: a file that never had a
// providers object is not an auth.json, and the login must not invent the shape
// around it.
func TestStoreLoginRefusesADocumentWithoutProviders(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(auth, []byte(`{"version":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := testNow()
	c := Credential{AccessToken: "a", RefreshToken: "r", ExpiresAt: now.Add(time.Hour)}
	_, err := StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
	if !errors.Is(err, ErrUnknown) {
		t.Fatalf("err = %v, want ErrUnknown: a document without providers is not a base", err)
	}
	if raw, _ := os.ReadFile(auth); string(raw) != `{"version":3}` {
		t.Fatalf("the document was changed: %q", raw)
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

	_, err := StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
	if !errors.Is(err, ErrUnknown) {
		t.Fatalf("err = %v, want ErrUnknown: a half-written file is evidence, not a base", err)
	}
	raw, _ := os.ReadFile(auth)
	if string(raw) != `{"providers":` {
		t.Fatalf("the unreadable file was changed: %q", raw)
	}
}

func TestStoreLoginRefusesWhileTheLockIsHeld(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	state := filepath.Join(dir, "state")
	lock, err := acquireLock(AuthLockPath(auth), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.release()

	now := testNow()
	c := Credential{AccessToken: "a", RefreshToken: "r", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked", err)
	}
	if _, err := os.Stat(auth); !os.IsNotExist(err) {
		t.Fatal("a login that could not take the lock wrote the authority anyway")
	}
}

// TestLoginRepairsARestoredAuthority is the reason the witness is replaced: a
// login over a restored file has to raise the epoch a stale witness refuses,
// or the runbook's named repair is a dead end.
func TestLoginRepairsARestoredAuthority(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// A restore: the authority is back at epoch 1, while the witness remembers
	// epoch 5 for the chain that was current before the restore.
	auth := writeAuth(t, dir, "restored-access", "restored-refresh", now.Add(time.Hour), 1)
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("spent-refresh")})

	c := Credential{AccessToken: "fresh-access", RefreshToken: "fresh-refresh", ExpiresAt: now.Add(time.Hour)}
	stored, err := StoreLogin(auth, state, c, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Epoch != 2 {
		t.Fatalf("epoch = %d, want 2 (the restored file's epoch plus one)", stored.Epoch)
	}
	r := &Refresher{AuthPath: auth, StateDir: state}
	if err := r.refuseRestore(stored); err != nil {
		t.Fatalf("the login did not repair the restore: %v", err)
	}
	if got := readWitness(t, state); got.Epoch != 2 || got.Fingerprint != Fingerprint("fresh-refresh") {
		t.Fatalf("witness = %+v, want the new chain at epoch 2", got)
	}
	// The repair must not disable the protection it repaired.
	old := Credential{AccessToken: "restored-access", RefreshToken: "restored-refresh", ExpiresAt: now.Add(time.Hour), Epoch: 1, EpochSet: true}
	if err := r.refuseRestore(old); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("restoring the spent file after the login gave %v, want ErrEpochRegressed", err)
	}
}

func readWitness(t *testing.T, stateDir string) highWater {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "credential-epoch"))
	if err != nil {
		t.Fatal(err)
	}
	var hw highWater
	if err := json.Unmarshal(raw, &hw); err != nil {
		t.Fatal(err)
	}
	return hw
}

func seedWitness(t *testing.T, stateDir string, hw highWater) {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(hw)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(stateDir, "credential-epoch"), append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
}

// TestStoreLoginReportsAWitnessItCouldNotWrite: the authority is the credential;
// the witness is the repair. A login that stored the first and not the second has
// to say so instead of claiming an epoch_regressed repair it did not make.
func TestStoreLoginReportsAWitnessItCouldNotWrite(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	// A dangling link is a state directory that cannot be created or written, and
	// it reads as "no witness", so the pre-write check passes and the failure
	// lands after the authority is durable. It fails the same way as root.
	state := filepath.Join(dir, "state")
	if err := os.Symlink(filepath.Join(dir, "missing"), state); err != nil {
		t.Fatal(err)
	}
	auth := filepath.Join(dir, "auth.json")
	c := Credential{AccessToken: "fresh-access", RefreshToken: "fresh-refresh", ExpiresAt: now.Add(time.Hour)}

	stored, err := StoreLogin(auth, state, c, 0, now)
	if !errors.Is(err, ErrStoredUnwitnessed) {
		t.Fatalf("err = %v, want ErrStoredUnwitnessed", err)
	}
	if stored.Epoch != 1 {
		t.Fatalf("stored epoch = %d, want 1: the authority is real", stored.Epoch)
	}
	if got, readErr := Read(auth); readErr != nil || got.RefreshToken != "fresh-refresh" {
		t.Fatalf("authority = %+v, %v; want the pasted grant stored", got, readErr)
	}
}

// TestStoreLoginRefusesACorruptWitness: an unreadable witness is evidence of a
// state this program does not understand. A login is a deliberate replacement of
// the credential, not of the witness's bytes, so it refuses before writing.
func TestStoreLoginRefusesACorruptWitness(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(filepath.Join(state, "credential-epoch"), 0o700); err != nil {
		t.Fatal(err)
	}
	auth := writeAuth(t, dir, "old-access", "old-refresh", now.Add(time.Hour), 3)
	before, _ := os.ReadFile(auth)

	c := Credential{AccessToken: "fresh-access", RefreshToken: "fresh-refresh", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("err = %v, want ErrUnknownOutcome", err)
	}
	if after, _ := os.ReadFile(auth); string(after) != string(before) {
		t.Fatal("the authority changed under a witness it could not read")
	}
}

// TestStoreLoginRefusesTheSameChainPastedBack: pasting the file's own token back
// is not a login. The epoch would rise while the chain did not, and the store
// would leave a credential every later refresh posts as spent.
func TestStoreLoginRefusesTheSameChainPastedBack(t *testing.T) {
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "restored-access", "restored-refresh", now.Add(time.Hour), 1)
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("restored-refresh")})
	before, _ := os.ReadFile(auth)

	c := Credential{AccessToken: "restored-access", RefreshToken: "restored-refresh", ExpiresAt: now.Add(time.Hour)}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("err = %v, want ErrLoginRefused", err)
	}
	if after, _ := os.ReadFile(auth); string(after) != string(before) {
		t.Fatal("the authority changed when the pasted token was the one it already carried")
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

// TestParseLoginGrantReadsAWholeAuthorityWithNoExpiresAt: a document paste is the
// recovery path, and a tool that writes expires_in but not expires_at must not be
// refused where the bare-token shape is accepted. The order is the same in both
// shapes: expires_at, else the token's exp, else now+expires_in.
func TestParseLoginGrantReadsAWholeAuthorityWithNoExpiresAt(t *testing.T) {
	now := testNow()
	t.Run("jwt exp", func(t *testing.T) {
		exp := now.Add(2 * time.Hour)
		doc := fmt.Sprintf(`{"providers":{"nous":{"access_token":%q,"refresh_token":"r","expires_in":3600}}}`,
			jwtWithExp(exp))
		c, err := ParseLoginGrant([]byte(doc), now)
		if err != nil {
			t.Fatal(err)
		}
		if !c.ExpiresAt.Equal(exp) {
			t.Fatalf("ExpiresAt = %s, want the token's exp %s", c.ExpiresAt, exp)
		}
	})
	t.Run("expires_in", func(t *testing.T) {
		doc := `{"providers":{"nous":{"access_token":"opaque","refresh_token":"r","expires_in":"1800"}}}`
		c, err := ParseLoginGrant([]byte(doc), now)
		if err != nil {
			t.Fatal(err)
		}
		if want := now.Add(30 * time.Minute); !c.ExpiresAt.Equal(want) {
			t.Fatalf("ExpiresAt = %s, want %s", c.ExpiresAt, want)
		}
	})
}

// TestParseLoginGrantRefusesALifetimeItCannotHold: time.Duration is nanoseconds
// in an int64, so a ttl above the arithmetic bound would overflow into the past
// and store an expiry that is already spent. "Infinity" is not a number either.
func TestParseLoginGrantRefusesALifetimeItCannotHold(t *testing.T) {
	now := testNow()
	for name, ttl := range map[string]string{
		"overflows a duration": `9223372037`,
		"as a string":          `"9223372037"`,
		"infinity":             `"Infinity"`,
		"not a number":         `"soon"`,
		"zero":                 `0`,
		"negative":             `-1`,
	} {
		t.Run(name, func(t *testing.T) {
			body := fmt.Sprintf(`{"access_token":"opaque","refresh_token":"r","expires_in":%s}`, ttl)
			_, err := ParseLoginGrant([]byte(body), now)
			if !errors.Is(err, ErrLoginRefused) {
				t.Fatalf("err = %v, want ErrLoginRefused: a lifetime that will not fit must be refused, not overflowed", err)
			}
		})
	}
	// The boundary case the portal actually sends still works.
	c, err := ParseLoginGrant([]byte(`{"access_token":"opaque","refresh_token":"r","expires_in":"3600"}`), now)
	if err != nil || c.ExpiresIn != 3600 {
		t.Fatalf("3600: credential = %+v, err = %v; a normal lifetime must still parse", c, err)
	}
}

// TestStoreLoginRefusesAPastedSnapshot: a document stamped with an epoch older
// than the authority is the `.bak` this store keeps. Its token was spent by the
// refresh that produced the current one, so storing it would point the witness at
// a spent chain and have the next refresh post it.
func TestStoreLoginRefusesAPastedSnapshot(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	auth := writeAuth(t, dir, "cur-access", "cur-refresh", now.Add(time.Hour), 5)
	before, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	snap := fmt.Sprintf(`{"providers":{"nous":{"access_token":"old-access","refresh_token":"old-refresh","expires_at":%q,"credential_epoch":4}}}`,
		now.Add(time.Hour).Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(snap), now)
	if err != nil {
		t.Fatal(err)
	}
	if !c.EpochSet || c.Epoch != 4 {
		t.Fatalf("Epoch = %d (set %v), want the document's 4", c.Epoch, c.EpochSet)
	}
	_, err = StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
	if !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed: an older document is a spent snapshot", err)
	}
	after, _ := os.ReadFile(auth)
	if string(after) != string(before) {
		t.Fatal("the authority changed under a refused snapshot")
	}
}

// TestStoreLoginAcceptsADocumentWithNoEpoch: a Hermes-era file carries no epoch,
// so there is nothing to compare and a paste of its chain is a login. The
// snapshot rule must not become "only a Keryx-written document may be pasted".
func TestStoreLoginAcceptsADocumentWithNoEpoch(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	auth := writeAuth(t, dir, "cur-access", "cur-refresh", now.Add(time.Hour), 5)
	doc := fmt.Sprintf(`{"providers":{"nous":{"access_token":"hermes-access","refresh_token":"hermes-refresh","expires_at":%q}}}`,
		now.Add(time.Hour).Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(doc), now)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now)
	if err != nil {
		t.Fatalf("a document with no epoch was refused: %v", err)
	}
	if stored.Epoch != 6 {
		t.Fatalf("epoch = %d, want 6: a login is still the next epoch", stored.Epoch)
	}
}

// TestStoreLoginClearsAStaleLifetime: a past expires_at derives a nonpositive
// TTL. The fields the previous file carried describe the previous lifetime, and
// keeping them beside the new obtained_at would leave one entry with two.
func TestStoreLoginClearsAStaleLifetime(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	auth := filepath.Join(dir, "auth.json")
	body := fmt.Sprintf(`{"providers":{"nous":{
	  "access_token":"old-access","refresh_token":"old-refresh",
	  "expires_at":%q,"expires_in":3600,"agent_key_expires_in":3600,
	  "obtained_at":%q,"agent_key_obtained_at":%q,"credential_epoch":3}}}`,
		now.Add(time.Hour).Format(time.RFC3339), now.Format(time.RFC3339), now.Format(time.RFC3339))
	if err := os.WriteFile(auth, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	past := now.Add(-time.Minute)
	grant := fmt.Sprintf(`{"access_token":"new-access","refresh_token":"new-refresh","expires_at":%q}`, past.Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(grant), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StoreLogin(auth, filepath.Join(dir, "state"), c, 0, now); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Providers map[string]map[string]json.RawMessage `json:"providers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	nous := doc.Providers["nous"]
	for _, key := range []string{"expires_in", "agent_key_expires_in"} {
		if _, ok := nous[key]; ok {
			t.Fatalf("%s survived a paste with no positive lifetime: the entry now describes two", key)
		}
	}
	if got := string(nous["expires_at"]); got != fmt.Sprintf("%q", past.UTC().Format(time.RFC3339)) {
		t.Fatalf("expires_at = %s, want the pasted past expiry", got)
	}
}

// TestStoreLoginRepairsAWitnessAboveTheNewEpoch: the non-rotating-portal
// recovery the runbook prescribes — move the authority aside, log in, Create at
// epoch 1. The witness still names this chain at the old, higher epoch, and the
// login must replace it: a login that left it would report success for a
// credential every refresh refuses, and a second login could not fix it (the
// authority now carries the same token, so that is ErrLoginRefused).
func TestStoreLoginRepairsAWitnessAboveTheNewEpoch(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	grant := Credential{
		AccessToken:  jwtWithExp(now.Add(time.Hour)),
		RefreshToken: "same-chain",
		ExpiresAt:    now.Add(time.Hour),
		ObtainedAt:   now,
		ExpiresIn:    3600,
	}
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("same-chain")})

	stored, err := StoreLogin(auth, state, grant, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	// The repair continues the witness's epoch for the chain it names, so the
	// files the witness already refused stay refused.
	if stored.Epoch != 6 {
		t.Fatalf("epoch = %d, want 6: the repair continues the witness", stored.Epoch)
	}
	witness := readWitness(t, state)
	if witness.Epoch != 6 || witness.Fingerprint != Fingerprint("same-chain") {
		t.Fatalf("witness = %+v, want the new chain at epoch 6: the login is the repair", witness)
	}
	// The state that matters: the refresh's restore check accepts the file.
	r := &Refresher{AuthPath: auth, StateDir: state}
	c, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.refuseRestore(c); err != nil {
		t.Fatalf("refuseRestore = %v; the login reported success for a credential refresh would refuse", err)
	}
}

// TestStoreLoginRefusesADocumentOlderThanTheWitness: with the authority gone,
// the witness is the only record of what was already applied. A document stamped
// below it, for a different chain, is the spent snapshot the epoch check catches
// when the authority is present.
func TestStoreLoginRefusesADocumentOlderThanTheWitness(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("current-chain")})

	snap := fmt.Sprintf(`{"providers":{"nous":{"access_token":"old-access","refresh_token":"old-chain","expires_at":%q,"credential_epoch":4}}}`,
		now.Add(time.Hour).Format(time.RFC3339))
	c, err := ParseLoginGrant([]byte(snap), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StoreLogin(auth, state, c, 0, now); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed: a document below the witness is older than what the daemon applied", err)
	}
	if _, err := os.Stat(auth); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the authority was created under a refused snapshot: %v", err)
	}
	if witness := readWitness(t, state); witness.Epoch != 5 {
		t.Fatalf("witness = %+v, want the seeded 5: a refusal writes nothing", witness)
	}
}

// TestStoreLoginContinuesTheWitnessEpochForTheSameChain: the repair must not
// lower the counter. With the authority gone, the witness is the only record of
// what the daemon already applied; restarting the same chain at 1 makes the
// same chain's older files boot again, which refuseRestore covered before.
func TestStoreLoginContinuesTheWitnessEpochForTheSameChain(t *testing.T) {
	dir := t.TempDir()
	now := testNow()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("same-chain")})

	grant := Credential{
		AccessToken:  jwtWithExp(now.Add(time.Hour)),
		RefreshToken: "same-chain",
		ExpiresAt:    now.Add(time.Hour),
		ObtainedAt:   now,
		ExpiresIn:    3600,
	}
	stored, err := StoreLogin(auth, state, grant, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Epoch != 6 {
		t.Fatalf("epoch = %d, want 6: the repair continues the witness, it does not restart it", stored.Epoch)
	}
	if witness := readWitness(t, state); witness.Epoch != 6 {
		t.Fatalf("witness = %+v, want epoch 6", witness)
	}

	// The property the counter exists for: an older file of this chain is refused.
	writeAuth(t, dir, "old-access", "same-chain", now.Add(time.Hour), 4)
	c, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	r := &Refresher{AuthPath: auth, StateDir: state}
	if err := r.refuseRestore(c); !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("refuseRestore = %v, want ErrEpochRegressed: the repair re-admitted an epoch-4 snapshot", err)
	}

	t.Run("a different chain still starts at 1", func(t *testing.T) {
		dir := t.TempDir()
		state := filepath.Join(dir, "state")
		auth := filepath.Join(dir, "auth.json")
		seedWitness(t, state, highWater{Epoch: 5, Fingerprint: Fingerprint("other-chain")})
		fresh := grant
		fresh.RefreshToken = "new-chain"
		stored, err := StoreLogin(auth, state, fresh, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Epoch != 1 {
			t.Fatalf("epoch = %d, want 1: there is no epoch to continue for a new chain", stored.Epoch)
		}
	})
}
