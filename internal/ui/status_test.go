package ui

import (
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
	"github.com/10xdev4u-alt/keryx/internal/guard"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata golden files")

func goldenNow() time.Time {
	return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
}

func baseSnapshot(now time.Time) cred.StatusSnapshot {
	return cred.StatusSnapshot{
		State:           cred.StateOK,
		Authority:       cred.PresencePresent,
		Epoch:           7,
		EpochSet:        true,
		HasAccessToken:  true,
		HasRefreshToken: true,
		ScopePresent:    true,
		ScopeOK:         true,
		AccessExpiresAt: now.Add(42*time.Minute + 18*time.Second),
		JournalPhase:    cred.JournalPhaseNone,
		Witness:         cred.PresencePresent,
		WitnessEpoch:    7,
		CheckedAt:       now,
	}
}

func TestStatusGoldens(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := goldenNow()

	cases := []struct {
		name string
		snap cred.StatusSnapshot
	}{
		{
			name: "ok",
			snap: baseSnapshot(now),
		},
		{
			name: "expiring",
			snap: func() cred.StatusSnapshot {
				s := baseSnapshot(now)
				s.State = cred.StateExpiring
				s.AccessExpiresAt = now.Add(4*time.Minute + 30*time.Second)
				return s
			}(),
		},
		{
			name: "unknown",
			snap: func() cred.StatusSnapshot {
				s := baseSnapshot(now)
				s.State = cred.StateUnknown
				s.Reason = cred.ReasonJournalSent
				s.JournalPhase = cred.JournalPhaseSent
				return s
			}(),
		},
		{
			name: "quarantined",
			snap: func() cred.StatusSnapshot {
				s := baseSnapshot(now)
				s.State = cred.StateQuarantined
				return s
			}(),
		},
		{
			name: "regressed",
			snap: func() cred.StatusSnapshot {
				s := baseSnapshot(now)
				s.State = cred.StateRegressed
				s.WitnessEpoch = 8
				return s
			}(),
		},
		{
			name: "challenge",
			snap: func() cred.StatusSnapshot {
				s := baseSnapshot(now)
				s.State = cred.StateChallenge
				s.JournalPhase = cred.JournalPhaseAnswered
				s.JournalStatus = 428
				return s
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotText := RenderText(tc.snap, Options{Version: "0.4.0"})
			checkGolden(t, filepath.Join("testdata", "status_"+tc.name+".txt"), []byte(gotText))
			if strings.Contains(gotText, "\x1b[") {
				t.Fatalf("text carries an ANSI escape: %q", gotText)
			}
			lines := strings.Split(strings.TrimSuffix(gotText, "\n"), "\n")
			if len(lines) > 12 {
				t.Fatalf("text has %d lines, want at most 12:\n%s", len(lines), gotText)
			}
			if !strings.Contains(gotText, "state       "+string(tc.snap.State)) {
				t.Fatalf("text does not print state %q:\n%s", tc.snap.State, gotText)
			}

			gotJSON, err := RenderJSON(tc.snap)
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, filepath.Join("testdata", "status_"+tc.name+".json"), gotJSON)
			var decoded map[string]any
			if err := json.Unmarshal(gotJSON, &decoded); err != nil {
				t.Fatalf("golden JSON does not parse: %v\n%s", err, gotJSON)
			}
			if decoded["state"] != string(tc.snap.State) {
				t.Fatalf("JSON state = %v, want %s", decoded["state"], tc.snap.State)
			}
		})
	}
}

func TestRenderUsesSnapshotClock(t *testing.T) {
	now := goldenNow()
	snap := baseSnapshot(now)
	got := RenderText(snap, Options{Version: "0.4.0"})
	if !strings.Contains(got, "valid 42m 18s (until 12:42:18Z)") {
		t.Fatalf("text did not use the snapshot's checked_at and expires_at:\n%s", got)
	}

	unknown := snap
	unknown.State = cred.StateUnknown
	unknown.Reason = cred.ReasonJournalSent
	unknown.JournalPhase = cred.JournalPhaseSent
	got = RenderText(unknown, Options{Version: "0.4.0"})
	if !strings.Contains(got, "serving the token on disk until 12:42:18Z. Do not re-login before then.") {
		t.Fatalf("UNKNOWN does not name the exact safe deadline with seconds:\n%s", got)
	}
}

func TestRenderCredentialAndExpiredBranches(t *testing.T) {
	now := goldenNow()

	missingScope := baseSnapshot(now)
	missingScope.ScopeOK = false
	got := RenderText(missingScope, Options{Version: "0.4.0"})
	if !strings.Contains(got, "scope lacks inference:invoke") {
		t.Fatalf("false ScopeOK does not print the missing-scope copy:\n%s", got)
	}

	noScope := baseSnapshot(now)
	noScope.ScopePresent = false
	got = RenderText(noScope, Options{Version: "0.4.0"})
	if !strings.Contains(got, "scope not recorded") {
		t.Fatalf("absent scope does not print not-recorded copy:\n%s", got)
	}

	expiredNow := baseSnapshot(now)
	expiredNow.AccessExpiresAt = now
	got = RenderText(expiredNow, Options{Version: "0.4.0"})
	if !strings.Contains(got, "expired 0s ago (at 12:00:00Z)") {
		t.Fatalf("zero remaining does not print the expired branch:\n%s", got)
	}

	// Sub saturates at time.Duration's minimum for a year-0001 expiry; the
	// magnitude must still render positive (not "expired -16s ago").
	yearOne := baseSnapshot(now)
	yearOne.AccessExpiresAt = time.Time{}
	got = RenderText(yearOne, Options{Version: "0.4.0"})
	if !strings.Contains(got, "expired 2562047h 47m 16s ago (at 00:00:00Z)") {
		t.Fatalf("saturated minimum duration renders wrong:\n%s", got)
	}
	if strings.Contains(got, "expired -") {
		t.Fatalf("saturated minimum duration rendered negative:\n%s", got)
	}

	expiredSent := baseSnapshot(now)
	expiredSent.State = cred.StateUnknown
	expiredSent.Reason = cred.ReasonJournalSent
	expiredSent.JournalPhase = cred.JournalPhaseSent
	expiredSent.AccessExpiresAt = now.Add(-time.Minute)
	got = RenderText(expiredSent, Options{Version: "0.4.0"})
	if !strings.Contains(got, "the token on disk has expired; run `keryx login`") {
		t.Fatalf("UNKNOWN with expired token does not print the expired action:\n%s", got)
	}
}

func TestRenderUnknownReasonsAndUnreadPresences(t *testing.T) {
	now := goldenNow()
	cases := []struct {
		name   string
		reason cred.StatusReason
		action string
	}{
		{"journal unreplayable", cred.ReasonJournalUnreplayable, "the refresh journal cannot be applied; inspect it and do not refresh"},
		{"state changing", cred.ReasonStateChanging, "the credential is being rewritten; retry in a moment and do not log in"},
		{"lock unverifiable", cred.ReasonLockUnverifiable, "the credential lock cannot be checked; inspect auth.lock and retry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSnapshot(now)
			s.State = cred.StateUnknown
			s.Reason = tc.reason
			if tc.reason == cred.ReasonStateChanging || tc.reason == cred.ReasonLockUnverifiable {
				s.Authority = cred.PresenceUnknown
				s.JournalPhase = cred.JournalPhaseUnknown
				s.Witness = cred.PresenceUnknown
				// Match unverifiedStatus: no token was observed, so the pre-fix
				// code would have rendered "access none", not a valid countdown.
				s.HasAccessToken = false
				s.AccessExpiresAt = time.Time{}
			}
			got := RenderText(s, Options{Version: "0.4.0"})
			if !strings.Contains(got, tc.action) {
				t.Fatalf("action missing %q:\n%s", tc.action, got)
			}
			if strings.Contains(got, "keryx login`") {
				t.Fatalf("an unstable snapshot must not recommend logging in:\n%s", got)
			}
			if tc.reason == cred.ReasonStateChanging || tc.reason == cred.ReasonLockUnverifiable {
				for _, want := range []string{"access      unknown", "credential  unknown", "journal     unknown", "witness     unknown"} {
					if !strings.Contains(got, want) {
						t.Fatalf("unread snapshot missing %q:\n%s", want, got)
					}
				}
				if strings.Contains(got, "access      none") {
					t.Fatalf("unread snapshot claimed access none:\n%s", got)
				}
			}
		})
	}

	t.Run("unreadable authority renders access unknown not none", func(t *testing.T) {
		s := baseSnapshot(now)
		s.State = cred.StateUnknown
		s.Reason = cred.ReasonAuthorityUnreadable
		s.Authority = cred.PresenceUnreadable
		s.HasAccessToken = false
		s.AccessExpiresAt = time.Time{}
		got := RenderText(s, Options{Version: "0.4.0"})
		for _, want := range []string{"access      unknown", "credential  unreadable"} {
			if !strings.Contains(got, want) {
				t.Fatalf("unreadable authority snapshot missing %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "access      none") {
			t.Fatalf("unreadable authority claimed access none:\n%s", got)
		}
	})
}

func TestChainUnvouchedActionCopy(t *testing.T) {
	now := goldenNow()
	s := baseSnapshot(now)
	s.State = cred.StateUnknown
	s.Reason = cred.ReasonChainUnvouched
	got := RenderText(s, Options{Version: "0.4.0"})
	want := "action      the credential witness does not vouch for the authority chain; run `keryx login`\n"
	if !strings.Contains(got, want) {
		t.Fatalf("UNKNOWN chain_unvouched action missing %q:\n%s", want, got)
	}
}

func TestPossiblySpentActionCopy(t *testing.T) {
	now := goldenNow()
	s := baseSnapshot(now)
	s.State = cred.StateUnknown
	s.Reason = cred.ReasonJournalPossiblySpent
	s.JournalPhase = cred.JournalPhaseAnswered
	s.JournalStatus = 500
	got := RenderText(s, Options{Version: "0.4.0"})
	want := "action      the last refresh may have spent the token; do not retry; a valid access token still serves; run `keryx login` after it expires or when ready\n"
	if !strings.Contains(got, want) {
		t.Fatalf("UNKNOWN journal_possibly_spent action missing %q:\n%s", want, got)
	}
	if strings.Contains(got, "Do not re-login before") {
		t.Fatalf("possibly-spent action used the sent-journal copy:\n%s", got)
	}
	if !strings.Contains(got, "state       UNKNOWN") || !strings.Contains(got, "journal     answered 500") {
		t.Fatalf("snapshot lines do not show UNKNOWN and answered 500:\n%s", got)
	}
	data, err := RenderJSON(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"reason": "journal_possibly_spent"`) {
		t.Fatalf("JSON reason is not journal_possibly_spent:\n%s", data)
	}
}

func TestEveryUIVisibleStringIsAKey(t *testing.T) {
	if len(stringTable) == 0 {
		t.Fatal("stringTable is empty")
	}
	for key, value := range stringTable {
		if value == "" {
			t.Errorf("stringTable[%q] is empty", key)
		}
	}

	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "strings.go" {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.Field:
				// A struct tag is not visible copy.
				return false
			case *ast.BasicLit:
				if x.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(x.Value)
				if err != nil {
					t.Errorf("%s: bad string literal %s: %v", fset.Position(x.Pos()), x.Value, err)
					return true
				}
				if value != "" {
					if _, ok := stringTable[value]; !ok {
						t.Errorf("%s: literal %q is not a key in strings.go; every visible string belongs in the table",
							fset.Position(x.Pos()), value)
					}
				}
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no UI production sources were scanned")
	}
}

// forbiddenName is one refresh or write operation a read-only status file must
// never name. Both the guard (which rejects refresh calls and the token endpoint
// in UI) and this import/call scan keep the status surface unable to spend or
// write.
var forbiddenNames = map[string]bool{
	"Refresh":            true,
	"RefreshAccessToken": true,
	"Replay":             true,
	"redeem":             true,
	"post":               true,
	"Write":              true,
	"Create":             true,
	"Insert":             true,
	"StoreLogin":         true,
	"WriteJournal":       true,
	"RemoveJournal":      true,
	"RemoveQuarantine":   true,
	"recordQuarantine":   true,
	"recordHighWater":    true,
	"replaceWitness":     true,
	"writeFileAtomic":    true,
	"WithAuthLock":       true,
	"EnableDrillSeam":    true,
	"ProveExclusion":     true,
}

var forbiddenOSWrites = map[string]bool{
	"WriteFile":  true,
	"Create":     true,
	"CreateTemp": true,
	"Remove":     true,
	"RemoveAll":  true,
	"Rename":     true,
	"Mkdir":      true,
	"MkdirAll":   true,
	"OpenFile":   true,
	"Chmod":      true,
	"Symlink":    true,
	"Truncate":   true,
}

var forbiddenImports = map[string]bool{
	"net":      true,
	"net/http": true,
	"net/url":  true,
	"os/exec":  true,
	"context":  true,
	"unsafe":   true,
	"github.com/10xdev4u-alt/keryx/internal/drill": true,
	"github.com/10xdev4u-alt/keryx/internal/proxy": true,
	"github.com/10xdev4u-alt/keryx/internal/owner": true,
	"github.com/10xdev4u-alt/keryx/internal/guard": true,
}

func TestStatusImportsNoRefresh(t *testing.T) {
	root := filepath.Join("..", "..")
	if violations, err := guard.Scan(root); err != nil {
		t.Fatal(err)
	} else if len(violations) != 0 {
		var b strings.Builder
		for _, v := range violations {
			b.WriteString(v.String() + "\n")
		}
		t.Fatalf("one-owner guard reported violations:\n%s", b.String())
	}

	files := []struct {
		path     string
		readOnly bool // cred/status.go is in the owner package but must still only read
	}{
		{path: "strings.go"},
		{path: "status.go"},
		{path: filepath.Join("..", "cred", "status.go"), readOnly: true},
		{path: filepath.Join("..", "cred", "health.go"), readOnly: true},
		{path: filepath.Join("..", "cred", "status_lock.go"), readOnly: true},
		{path: filepath.Join("..", "cred", "status_lock_unix.go"), readOnly: true},
		{path: filepath.Join("..", "cred", "status_lock_stub.go"), readOnly: true},
		{path: filepath.Join("..", "..", "cmd", "keryx", "status.go"), readOnly: true},
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if name == "strings.go" || name == "status.go" {
			continue
		}
		files = append(files, struct {
			path     string
			readOnly bool
		}{path: name})
	}

	fset := token.NewFileSet()
	for _, file := range files {
		f, err := parser.ParseFile(fset, file.path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file.path, err)
		}
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				imp = spec.Path.Value
			}
			if forbiddenImports[imp] {
				t.Errorf("%s:%d: imports %q; a read-only status surface may not reach the network, exec, or writable internal packages",
					file.path, fset.Position(spec.Pos()).Line, imp)
			}
			if !file.readOnly && strings.Contains(imp, ".") && imp != "github.com/10xdev4u-alt/keryx/internal/cred" {
				t.Errorf("%s:%d: imports %q; UI status code may only import the snapshot package and the standard library",
					file.path, fset.Position(spec.Pos()).Line, imp)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok {
					if id.Name == "cred" && forbiddenNames[x.Sel.Name] {
						t.Errorf("%s: calls cred.%s; status is read-only", fset.Position(x.Pos()), x.Sel.Name)
					}
					if id.Name == "os" && forbiddenOSWrites[x.Sel.Name] {
						t.Errorf("%s: calls os.%s; status may not write", fset.Position(x.Pos()), x.Sel.Name)
					}
				}
				if forbiddenNames[x.Sel.Name] {
					t.Errorf("%s: references %s; status is read-only", fset.Position(x.Pos()), x.Sel.Name)
				}
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && forbiddenNames[id.Name] {
					t.Errorf("%s: calls %s; status is read-only", fset.Position(x.Pos()), id.Name)
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					value, err := strconv.Unquote(x.Value)
					if err != nil {
						return true
					}
					if strings.Contains(value, "oauth/token") {
						t.Errorf("%s: names the token endpoint; status may not redeem", fset.Position(x.Pos()))
					}
				}
			}
			return true
		})
	}
}

func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s: %v (run `go test ./internal/ui -update` to write it)", path, err)
	}
	if string(got) != string(want) {
		t.Fatalf("golden mismatch for %s:\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}
