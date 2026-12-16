package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSecondRedeemerFails(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/proxy/server.go", `package proxy
const endpoint = "/api/oauth/token"`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != RuleSecondRedeemer {
		t.Fatalf("violations = %v, want one second-redeemer", got)
	}
	if !strings.HasSuffix(got[0].File, filepath.Join("internal", "proxy", "server.go")) {
		t.Fatalf("file = %q, want the offending file", got[0].File)
	}
}

func TestOwnerMayRedeem(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/cred/refresh.go", `package cred
const endpoint = "/api/oauth/token"`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("violations = %v, want none", got)
	}
}

func TestReadOnlySurfaceCannotRefresh(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/ui/status.go", `package ui
func render() { cred.Refresh() }`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != RuleRefreshInUI {
		t.Fatalf("violations = %v, want one refresh-in-ui", got)
	}
}

func TestHermesExecFails(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/compat/hermes.go", `package compat
func run() { exec.Command("hermes", "auth", "status") }`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != RuleHermesExec {
		t.Fatalf("violations = %v, want one hermes-exec", got)
	}
}

func TestSeamAssignmentOutsideATestFails(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/cred/boot.go", `package cred
func boot() {
	flock = func(int, int) error { return nil }
}`)
	// Mid-line is still an assignment; a field of another struct is not the seam.
	write(t, root, "internal/cred/boot_inline.go", `package cred
func init() { stillSameFile = sameInode }
func other() { cfg.flock = nil }`)
	write(t, root, "internal/cred/lock_test.go", `package cred
func TestX(t *testing.T) {
	flock = nil
}`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("violations = %v, want two seam assignments outside a test", got)
	}
	for _, v := range got {
		if v.Rule != RuleSeamTestOnly {
			t.Fatalf("rule = %q, want %q", v.Rule, RuleSeamTestOnly)
		}
		if strings.HasSuffix(v.File, "_test.go") {
			t.Fatalf("file = %q: a _test.go may assign the seam", v.File)
		}
	}
}

func TestSeamDeclarationIsNotAnAssignment(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/cred/lock_unix.go", `package cred
var flock = syscall.Flock`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("violations = %v, want none: declaring the seam is the point", got)
	}
}

// TestRepositoryIsClean is the guard CI runs on every push. It walks this repo,
// so a new second redeemer fails the build even if its own test forgets to look.
func TestRepositoryIsClean(t *testing.T) {
	got, err := Scan(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		var b strings.Builder
		for _, v := range got {
			b.WriteString(v.String() + "\n")
		}
		t.Fatalf("repository breaks the one-owner rule:\n%s", b.String())
	}
}
