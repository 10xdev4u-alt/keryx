package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckAddr: a shell drill writes "-addr 127.0.0.1:8687", and the most
// natural spelling of that is "localhost", so refusing the name and claiming it
// is not loopback is a trap in a runbook.
func TestCheckAddr(t *testing.T) {
	loopback := []string{
		"127.0.0.1:8687",
		"127.0.0.1:0",
		"[::1]:8687",
		"localhost:8687",
	}
	for _, addr := range loopback {
		if err := checkAddr(addr, false); err != nil {
			t.Errorf("checkAddr(%q) = %v, want nil", addr, err)
		}
	}

	refused := []string{
		"0.0.0.0:8687", // every interface
		":8687",        // every interface, spelled shorter
		"10.0.0.1:8687",
		"example.com:8687",
	}
	for _, addr := range refused {
		err := checkAddr(addr, false)
		if err == nil {
			t.Errorf("checkAddr(%q) = nil, want a refusal: the stub has no auth", addr)
			continue
		}
		if !strings.Contains(err.Error(), "-allow-remote") {
			t.Errorf("checkAddr(%q) = %v, want the error to name -allow-remote", addr, err)
		}
	}

	if err := checkAddr("0.0.0.0:8687", true); err != nil {
		t.Errorf("checkAddr with -allow-remote = %v, want nil", err)
	}
	if err := checkAddr("nonsense", false); err == nil {
		t.Error("checkAddr without a port = nil, want a SplitHostPort error")
	}
}

// TestReadAuthority seeds the chain from the authority under test, because a
// token on the command line is visible in ps.
func TestReadAuthority(t *testing.T) {
	dir := t.TempDir()

	t.Run("reads providers.nous", func(t *testing.T) {
		p := filepath.Join(dir, "auth.json")
		body := `{"providers":{"nous":{"access_token":"a-1","refresh_token":"r-1"}}}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		a, r, err := readAuthority(p)
		if err != nil {
			t.Fatal(err)
		}
		if a != "a-1" || r != "r-1" {
			t.Fatalf("readAuthority = (%q, %q), want the file's pair", a, r)
		}
	})

	t.Run("an empty refresh is refused", func(t *testing.T) {
		p := filepath.Join(dir, "empty.json")
		if err := os.WriteFile(p, []byte(`{"providers":{"nous":{"access_token":"a"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readAuthority(p); err == nil || !strings.Contains(err.Error(), "refresh_token") {
			t.Fatalf("readAuthority = %v, want a refusal naming refresh_token", err)
		}
	})

	t.Run("a file that is not JSON is refused", func(t *testing.T) {
		p := filepath.Join(dir, "junk.json")
		if err := os.WriteFile(p, []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readAuthority(p); err == nil {
			t.Fatal("readAuthority = nil, want a parse error")
		}
	})

	t.Run("a missing file is refused", func(t *testing.T) {
		if _, _, err := readAuthority(filepath.Join(dir, "absent.json")); err == nil {
			t.Fatal("readAuthority = nil, want a missing-file error")
		}
	})
}
