package cred

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const valid = `{
  "version": 3,
  "active_provider": "nous",
  "providers": {
    "nous": {
      "access_token": "access-abc",
      "refresh_token": "refresh-def",
      "token_type": "Bearer",
      "scope": "inference:invoke",
      "expires_at": "2026-12-15T21:31:04Z",
      "credential_epoch": 7
    },
    "other": {"access_token": "must-survive"}
  },
  "credential_pool": {"nous": [{"access_token": "derived"}]}
}`

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadsTheAuthority(t *testing.T) {
	c, err := Read(writeTemp(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessToken != "access-abc" || c.RefreshToken != "refresh-def" {
		t.Fatalf("tokens = %q/%q, want the fixture values", c.AccessToken, c.RefreshToken)
	}
	if c.Epoch != 7 {
		t.Fatalf("epoch = %d, want 7", c.Epoch)
	}
	want := time.Date(2026, 12, 15, 21, 31, 4, 0, time.UTC)
	if !c.ExpiresAt.Equal(want) {
		t.Fatalf("expires_at = %s, want %s", c.ExpiresAt, want)
	}
}

func TestMissingFileIsAbsent(t *testing.T) {
	_, err := Read(filepath.Join(t.TempDir(), "auth.json"))
	if !errors.Is(err, ErrAbsent) {
		t.Fatalf("err = %v, want ErrAbsent", err)
	}
	if errors.Is(err, ErrUnknown) {
		t.Fatalf("err = %v, want absent, not unknown", err)
	}
}

func TestUnparseableStoreIsUnknown(t *testing.T) {
	for _, body := range []string{
		`{"providers":`,
		`not json at all`,
		`[]`,
		`null`,
	} {
		_, err := Read(writeTemp(t, body))
		if !errors.Is(err, ErrUnknown) {
			t.Errorf("body %q: err = %v, want ErrUnknown", body, err)
		}
		if errors.Is(err, ErrAbsent) {
			t.Errorf("body %q: err = %v, must not be reported as absent", body, err)
		}
	}
}

func TestWrongShapesAreUnknownNotAbsent(t *testing.T) {
	for name, body := range map[string]string{
		"providers not an object": `{"providers": "nope"}`,
		"nous not an object":      `{"providers": {"nous": 5}}`,
		"access missing":          `{"providers": {"nous": {"refresh_token": "r", "expires_at": "2026-12-15T21:31:04Z"}}}`,
		"access empty":            `{"providers": {"nous": {"access_token": "", "refresh_token": "r", "expires_at": "2026-12-15T21:31:04Z"}}}`,
		"refresh missing":         `{"providers": {"nous": {"access_token": "a", "expires_at": "2026-12-15T21:31:04Z"}}}`,
		"expiry missing":          `{"providers": {"nous": {"access_token": "a", "refresh_token": "r"}}}`,
		"expiry not RFC 3339":     `{"providers": {"nous": {"access_token": "a", "refresh_token": "r", "expires_at": "tomorrow"}}}`,
		"expiry is a number":      `{"providers": {"nous": {"access_token": "a", "refresh_token": "r", "expires_at": 1765824664}}}`,
		"epoch not an integer":    `{"providers": {"nous": {"access_token": "a", "refresh_token": "r", "expires_at": "2026-12-15T21:31:04Z", "credential_epoch": "seven"}}}`,
		"epoch negative":          `{"providers": {"nous": {"access_token": "a", "refresh_token": "r", "expires_at": "2026-12-15T21:31:04Z", "credential_epoch": -1}}}`,
	} {
		_, err := Read(writeTemp(t, body))
		if !errors.Is(err, ErrUnknown) {
			t.Errorf("%s: err = %v, want ErrUnknown", name, err)
		}
	}
}

func TestNoNousEntryIsAbsent(t *testing.T) {
	_, err := Read(writeTemp(t, `{"providers": {"other": {"access_token": "x"}}}`))
	if !errors.Is(err, ErrAbsent) {
		t.Fatalf("err = %v, want ErrAbsent", err)
	}
}

func TestFileWithoutProvidersIsAbsent(t *testing.T) {
	_, err := Read(writeTemp(t, `{"version": 3}`))
	if !errors.Is(err, ErrAbsent) {
		t.Fatalf("err = %v, want ErrAbsent", err)
	}
}

func TestEpochDefaultsToZeroForPreKeryxFiles(t *testing.T) {
	body := `{"providers": {"nous": {"access_token": "a", "refresh_token": "r", "expires_at": "2026-12-15T21:31:04Z"}}}`
	c, err := Read(writeTemp(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if c.Epoch != 0 {
		t.Fatalf("epoch = %d, want 0 for a file written before the epoch existed", c.Epoch)
	}
}

func TestErrorNamesTheFile(t *testing.T) {
	p := writeTemp(t, `{"providers":`)
	_, err := Read(p)
	if err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("err = %v, want the path in the message", err)
	}
}
