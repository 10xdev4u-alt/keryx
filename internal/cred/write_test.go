package cred

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) (string, []byte) {
	t.Helper()
	p := writeTemp(t, valid)
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, before
}

func newCred() Credential {
	return Credential{
		AccessToken:  "access-new",
		RefreshToken: "refresh-new",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    time.Date(2026, 12, 15, 22, 0, 0, 0, time.UTC),
		Epoch:        8,
	}
}

func TestWritePreservesEverythingExceptNous(t *testing.T) {
	p, _ := fixture(t)
	if err := Write(p, newCred()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	var providers map[string]json.RawMessage
	if err := json.Unmarshal(top["providers"], &providers); err != nil {
		t.Fatal(err)
	}
	if got := string(providers["other"]); !strings.Contains(got, "must-survive") {
		t.Fatalf("other provider = %s, want untouched", got)
	}
	if got := string(top["credential_pool"]); !strings.Contains(got, "derived") {
		t.Fatalf("credential_pool = %s, want untouched", got)
	}
	c, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessToken != "access-new" || c.RefreshToken != "refresh-new" || c.Epoch != 8 {
		t.Fatalf("read back %+v, want the written credential", c)
	}
}

func TestWriteBacksUpThePreviousValidFileByteForByte(t *testing.T) {
	p, before := fixture(t)
	if err := Write(p, newCred()); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(p + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != string(before) {
		t.Fatalf(".bak differs from the previous authority")
	}
}

func TestUnparseableStoreIsNeverOverwritten(t *testing.T) {
	p := writeTemp(t, `{"providers":`)
	before, _ := os.ReadFile(p)
	err := Write(p, newCred())
	if !errors.Is(err, ErrUnknown) {
		t.Fatalf("err = %v, want ErrUnknown", err)
	}
	after, _ := os.ReadFile(p)
	if string(after) != string(before) {
		t.Fatalf("the corrupt file was modified")
	}
	if _, err := os.Stat(p + ".bak"); !os.IsNotExist(err) {
		t.Fatalf(".bak was created from a file that does not parse")
	}
}

func TestWriteRefusesUnsetEpoch(t *testing.T) {
	p, before := fixture(t)
	c := newCred()
	c.Epoch = 0
	err := Write(p, c)
	if !errors.Is(err, ErrEpochUnset) {
		t.Fatalf("err = %v, want ErrEpochUnset", err)
	}
	after, _ := os.ReadFile(p)
	if string(after) != string(before) {
		t.Fatalf("a refused first write changed the authority")
	}
}

func TestWriteRefusesEpochRegression(t *testing.T) {
	p, before := fixture(t) // epoch 7
	c := newCred()
	c.Epoch = 6
	err := Write(p, c)
	if !errors.Is(err, ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed", err)
	}
	after, _ := os.ReadFile(p)
	if string(after) != string(before) {
		t.Fatalf("a refused write changed the authority")
	}
}

func TestWriteLeavesNoTempFiles(t *testing.T) {
	p, _ := fixture(t)
	if err := Write(p, newCred()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(p))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".keryx-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestWriteKeepsEquivalentAgentKey(t *testing.T) {
	p, _ := fixture(t)
	if err := Write(p, newCred()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	var top map[string]json.RawMessage
	_ = json.Unmarshal(data, &top)
	var providers map[string]json.RawMessage
	_ = json.Unmarshal(top["providers"], &providers)
	var nous map[string]json.RawMessage
	_ = json.Unmarshal(providers["nous"], &nous)
	var agentKey string
	_ = json.Unmarshal(nous["agent_key"], &agentKey)
	if agentKey != "access-new" {
		t.Fatalf("agent_key = %q, want the access token", agentKey)
	}
	var epoch int64
	_ = json.Unmarshal(nous["credential_epoch"], &epoch)
	if epoch != 8 {
		t.Fatalf("credential_epoch = %d, want 8", epoch)
	}
}

func TestWriteUsesPrivatePermissions(t *testing.T) {
	p, _ := fixture(t)
	if err := Write(p, newCred()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{p, p + ".bak"} {
		fi, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s mode = %o, want 600", name, perm)
		}
	}
}

func TestWriteCreatesActiveProviderWhenMissing(t *testing.T) {
	body := `{"providers": {"nous": {"access_token": "a", "refresh_token": "r", "expires_at": "2026-12-15T21:31:04Z"}}}`
	p := writeTemp(t, body)
	if err := Write(p, newCred()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	var top map[string]json.RawMessage
	_ = json.Unmarshal(data, &top)
	var active string
	_ = json.Unmarshal(top["active_provider"], &active)
	if active != "nous" {
		t.Fatalf("active_provider = %q, want nous", active)
	}
}

func TestWriteRefusesMissingFile(t *testing.T) {
	err := Write(filepath.Join(t.TempDir(), "auth.json"), newCred())
	if !errors.Is(err, ErrAbsent) {
		t.Fatalf("err = %v, want ErrAbsent", err)
	}
}

// Insert exists for a document that has no providers.nous. One that already
// carries the entry is a Write: inserting would overwrite a credential without
// the epoch check, which is the mistake the whole store exists to refuse.
func TestInsertRefusesADocumentThatAlreadyCarriesNous(t *testing.T) {
	p, before := fixture(t)
	err := Insert(p, newCred())
	if err == nil {
		t.Fatal("Insert overwrote a document that already carried providers.nous")
	}
	if !strings.Contains(err.Error(), "already carries") {
		t.Fatalf("err = %v, want the misuse named", err)
	}
	after, _ := os.ReadFile(p)
	if string(after) != string(before) {
		t.Fatal("a refused Insert changed the document")
	}
}

func TestInsertNeedsAFileToAddTo(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auth.json")
	if err := Insert(p, newCred()); !errors.Is(err, ErrAbsent) {
		t.Fatalf("err = %v, want ErrAbsent: no file is the caller's Create signal", err)
	}
}
