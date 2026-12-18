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

// TestTheDaemonMayNotRedeem: cmd/keryx is not a test file, so the endpoint in
// its production code is the second redeemer the rule exists for. serve reads
// the token and calls the refresher; nothing in the command posts a refresh.
func TestTheDaemonMayNotRedeem(t *testing.T) {
	root := t.TempDir()
	write(t, root, filepath.Join("cmd", "keryx", "serve.go"), `package main
const endpoint = "/api/oauth/token"`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != RuleSecondRedeemer {
		t.Fatalf("violations = %v, want one second-redeemer", got)
	}
}

// TestAFakePortalMayNameTheEndpoint: a test that answers a refresh POST has to
// recognize the path. The rule is about the shipping binary, and the file name
// is the distinction it makes.
func TestAFakePortalMayNameTheEndpoint(t *testing.T) {
	root := t.TempDir()
	write(t, root, filepath.Join("cmd", "keryx", "serve_test.go"), `package main
const endpoint = "/api/oauth/token"`)
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("violations = %v, want none in a _test.go", got)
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

// TestTheSeamRuleDoesNotDependOnTheScanRoot is R5-L1: the rule compared a
// root-relative path prefix, so scanning `internal/` instead of `.` silently
// stopped applying it. The package name is not relative to anything.
func TestTheSeamRuleDoesNotDependOnTheScanRoot(t *testing.T) {
	root := t.TempDir()
	write(t, root, "internal/cred/refresh.go", "package cred\n\nfunc init() { drillRoot = \"/\" }\n")

	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("violations from the repo root = %v, want one", got)
	}

	got, err = Scan(filepath.Join(root, "internal"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("violations from internal/ = %v, want one: the rule must not depend on where the scan starts", got)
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

func TestStubPortalIsNotLinkedIntoProduction(t *testing.T) {
	const imp = "\t\"github.com/10xdev4u-alt/keryx/internal/drill\""

	t.Run("proxy importing it is a violation", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, "internal/proxy/server.go", "package proxy\n\nimport (\n"+imp+"\n)\n")
		got, err := Scan(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Rule != RuleDrillTestOnly {
			t.Fatalf("violations = %v, want one drill-in-production", got)
		}
	})

	t.Run("a test may import it", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, "internal/cred/refresh_test.go", "package cred\n\nimport (\n"+imp+"\n)\n")
		if got, err := Scan(root); err != nil || len(got) != 0 {
			t.Fatalf("violations = %v err = %v, want none", got, err)
		}
	})

	t.Run("stubd may import it", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, "internal/drill/stubd/main.go", "package main\n\nimport (\n"+imp+"\n)\n")
		if got, err := Scan(root); err != nil || len(got) != 0 {
			t.Fatalf("violations = %v err = %v, want none", got, err)
		}
	})
}

func TestGuardDirectoryIsNotAWayPastTheStubRule(t *testing.T) {
	// A non-test file in internal/guard used to be allowlisted, so a re-export
	// there linked the stub into the binary with every rule green.
	root := t.TempDir()
	write(t, root, "internal/guard/export.go", "package guard\n\nimport (\n\t\"github.com/10xdev4u-alt/keryx/internal/drill\"\n)\n\nfunc Leak() *drill.Portal { return drill.NewPortal() }\n")
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != RuleDrillTestOnly {
		t.Fatalf("violations = %v, want one drill-in-production", got)
	}
}

func TestAMentionIsNotAnImport(t *testing.T) {
	root := t.TempDir()
	// The line ends with the quoted path, so an import rule without the comment
	// skip does call it a violation: this fixture pins the skip.
	write(t, root, "internal/cred/store.go", "package cred\n\n// Do not import \"github.com/10xdev4u-alt/keryx/internal/drill\"\nfunc f() {}\n")
	if got, err := Scan(root); err != nil || len(got) != 0 {
		t.Fatalf("violations = %v err = %v, want none: a comment is not a link", got, err)
	}
}

func TestATrailingCommentDoesNotHideAnImport(t *testing.T) {
	const imp = "\t\"github.com/10xdev4u-alt/keryx/internal/drill\""

	for _, body := range []string{
		"package proxy\n\nimport (\n" + imp + " // the stub, test-only\n)\n",
		"package proxy\n\nimport " + imp + " // the stub, test-only\n",
	} {
		root := t.TempDir()
		write(t, root, "internal/proxy/server.go", body)
		got, err := Scan(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Rule != RuleDrillTestOnly {
			t.Fatalf("violations = %v, want one drill-in-production: a comment after an import spec must not hide it", got)
		}
	}
}

func TestASymlinkIsAViolation(t *testing.T) {
	// Go resolves an explicit import through a directory symlink, so a
	// committed symlink links code the walk never read. The rule reports one
	// instead of following it: following needs loop detection, and the tree has
	// no legitimate symlink to preserve.
	outside := t.TempDir()
	write(t, outside, "pkg/pkg.go", "package pkg\n")
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "internal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "internal", "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != RuleSymlink {
		t.Fatalf("violations = %v, want one symlink", got)
	}
	if !strings.HasSuffix(got[0].File, filepath.Join("internal", "linked")) {
		t.Fatalf("file = %q, want the link itself", got[0].File)
	}
}

func TestARawStringImportIsTheSamePackage(t *testing.T) {
	// Go allows a raw string literal as an import path, so an exact match on the
	// double-quoted spelling links the stub and stays green.
	const raw = "\t`github.com/10xdev4u-alt/keryx/internal/drill`"

	for _, body := range []string{
		"package proxy\n\nimport (\n" + raw + "\n)\n",
		"package proxy\n\nimport " + raw + "\n",
	} {
		root := t.TempDir()
		write(t, root, "internal/proxy/server.go", body)
		got, err := Scan(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Rule != RuleDrillTestOnly {
			t.Fatalf("violations = %v, want one drill-in-production: a raw-string import resolves the same package", got)
		}
	}
}

func TestTheDrillBlockIsATestSeam(t *testing.T) {
	// drillBlock is what KERYX_DRILL_PAUSE waits on. A production assignment
	// would make every drill instant a no-op that still reports itself.
	root := t.TempDir()
	write(t, root, "internal/cred/drill.go", "package cred\n\nfunc init() { drillBlock = func() {} }\n")
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != RuleSeamTestOnly {
		t.Fatalf("violations = %v, want one seam-in-production", got)
	}

	// The declaration itself is not an assignment.
	root = t.TempDir()
	write(t, root, "internal/cred/drill.go", "package cred\n\nvar drillBlock = func() {}\n")
	if got, err := Scan(root); err != nil || len(got) != 0 {
		t.Fatalf("violations = %v err = %v, want none", got, err)
	}
}

func TestTheDrillRootIsAssignedOnlyByItsSetter(t *testing.T) {
	// drillRoot arms the seam. A production assignment anywhere but the setter
	// makes KERYX_DRILL_PAUSE fire for paths no drill checked, and an earlier
	// rule could not see the difference between that and the setter line.
	cases := []struct {
		name string
		file string
		body string
		want int
	}{
		{
			name: "init in the declaring file",
			file: "internal/cred/drill.go",
			body: "package cred\n\nvar drillRoot string\n\nfunc init() { drillRoot = \"/\" }\n",
			want: 1,
		},
		{
			name: "another file in the package",
			file: "internal/cred/refresh.go",
			body: "package cred\n\nfunc init() {\n\tdrillRoot = \"/\"\n}\n",
			want: 1,
		},
		{
			name: "a function literal hiding the name",
			file: "internal/cred/refresh.go",
			body: "package cred\n\nvar f = func() { drillRoot = \"/\" }\n",
			want: 1,
		},
		{
			name: "the setter has to assign",
			file: "internal/cred/drill.go",
			body: "package cred\n\nvar drillRoot string\n\nfunc EnableDrillSeam(root string) {\n\tdrillRoot = root\n}\n",
			want: 0,
		},
		{
			name: "a test may assign",
			file: "internal/cred/drill_test.go",
			body: "package cred\n\nfunc TestX(t *testing.T) { drillRoot = t.TempDir() }\n",
			want: 0,
		},
		{
			// The name alone is a master key: a method with the setter's name in
			// another file arms the seam and passes every test.
			name: "a method with the setter's name",
			file: "internal/cred/lock_unix.go",
			body: "package cred\n\nfunc (r *Refresher) EnableDrillSeam() { drillRoot = \"/\" }\n",
			want: 1,
		},
		{
			name: "the setter's name in the wrong file",
			file: "internal/cred/other.go",
			body: "package cred\n\nfunc EnableDrillSeam(root string) { drillRoot = root }\n",
			want: 1,
		},
		{
			// Receivers are part of the key: a method named EnableDrillSeam on a
			// type is not the command's entry point, even in the right file.
			name: "the setter's name as a method in its file",
			file: "internal/cred/drill.go",
			body: "package cred\n\nfunc (r *Refresher) EnableDrillSeam() { drillRoot = \"/\" }\n",
			want: 1,
		},
		{
			name: "a seam without an owner",
			file: "internal/cred/lock_unix.go",
			body: "package cred\n\nfunc EnableDrillSeam() { flock = nil }\n",
			want: 1,
		},
		{
			name: "the address of a seam",
			file: "internal/cred/other.go",
			body: "package cred\n\nfunc f() { p := &drillRoot; _ = p }\n",
			want: 1,
		},
		{
			// Another package's `flock` is not this seam; reporting it would
			// teach the reader that the rule is noise.
			name: "another package's own name",
			file: "internal/proxy/server.go",
			body: "package proxy\n\nfunc f() { flock = nil }\n",
			want: 0,
		},
		{
			// A range statement assigns through Key/Value, not Lhs.
			name: "a range statement",
			file: "internal/cred/refresh.go",
			body: "package cred\n\nfunc arm() {\n\tfor _, drillRoot = range []string{\"/\"} {\n\t}\n}\n",
			want: 1,
		},
		{
			// `:=` shadows the seam with a new local; it does not arm it.
			name: "a shadowing declaration",
			file: "internal/cred/refresh.go",
			body: "package cred\n\nfunc f() {\n\tdrillRoot := \"/\"\n\t_ = drillRoot\n}\n",
			want: 0,
		},
		{
			// One statement, two findings about it: the report is one line.
			name: "an assignment and its address on one line",
			file: "internal/cred/other.go",
			body: "package cred\n\nfunc f() { drillRoot = &drillRoot }\n",
			want: 1,
		},
		{
			// An increment is an assignment with no `=` for the other cases.
			name: "an increment",
			file: "internal/cred/lock_unix.go",
			body: "package cred\n\nfunc f() { flock++ }\n",
			want: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, tc.file, tc.body)
			got, err := Scan(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tc.want {
				t.Fatalf("violations = %v, want %d", got, tc.want)
			}
			for _, v := range got {
				if v.Rule != RuleSeamTestOnly {
					t.Fatalf("rule = %q, want %q", v.Rule, RuleSeamTestOnly)
				}
			}
		})
	}
}
