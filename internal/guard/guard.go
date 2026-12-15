// Package guard enforces the one-owner rule over the source tree.
//
// These are architecture tests, not style tests: they fail when a second
// redeemer of the refresh token appears, when a read-only surface imports the
// refresh, or when something shells out to Hermes. The rules live here so the
// review does not depend on someone remembering them.
package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Violation is one rule broken at one place.
type Violation struct {
	Rule string
	File string
	Line int
	Text string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", v.File, v.Line, v.Rule, strings.TrimSpace(v.Text))
}

// Rule names, stable enough to grep in CI output.
const (
	RuleSecondRedeemer = "only internal/cred may reach the token endpoint"
	RuleRefreshInUI    = "read-only surfaces must not refresh"
	RuleHermesExec     = "nothing may execute Hermes"
)

// authEndpoint is the only path whose POST rotates the credential.
const authEndpoint = "/api/oauth/token"

// allowedEndpoint lists the packages that may mention the endpoint: the owner,
// the stub portal (test-only), and this package (the rule itself).
var allowedEndpoint = []string{
	filepath.Join("internal", "cred") + string(filepath.Separator),
	filepath.Join("internal", "drill") + string(filepath.Separator),
	filepath.Join("internal", "guard") + string(filepath.Separator),
}

// Scan walks root and returns every violation, ordered by file and line.
func Scan(root string) ([]Violation, error) {
	var out []Violation
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "node_modules" || name == ".worktrees" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out = append(out, scanFile(rel, string(b))...)
		return nil
	})
	return out, err
}

func scanFile(rel, body string) []Violation {
	var out []Violation
	for i, line := range strings.Split(body, "\n") {
		n := i + 1
		if strings.Contains(line, authEndpoint) && !endpointAllowed(rel) {
			out = append(out, Violation{RuleSecondRedeemer, rel, n, line})
		}
		if isReadOnlySurface(rel) && (strings.Contains(line, "cred.Refresh") ||
			strings.Contains(line, "RefreshAccessToken(")) {
			out = append(out, Violation{RuleRefreshInUI, rel, n, line})
		}
		if !strings.HasPrefix(rel, filepath.Join("internal", "guard")+string(filepath.Separator)) &&
			strings.Contains(line, `exec.Command("hermes"`) {
			out = append(out, Violation{RuleHermesExec, rel, n, line})
		}
	}
	return out
}

func endpointAllowed(rel string) bool {
	for _, prefix := range allowedEndpoint {
		if strings.HasPrefix(rel, prefix) {
			return true
		}
	}
	return false
}

func isReadOnlySurface(rel string) bool {
	return strings.HasPrefix(rel, filepath.Join("internal", "ui")+string(filepath.Separator)) ||
		strings.HasPrefix(rel, filepath.Join("internal", "watch")+string(filepath.Separator))
}
