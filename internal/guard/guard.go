// Package guard enforces the one-owner rule over the source tree.
//
// These are architecture tests, not style tests: they fail when a second
// redeemer of the refresh token appears, when a read-only surface imports the
// refresh, or when something shells out to Hermes. The rules live here so the
// review does not depend on someone remembering them.
package guard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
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
	RuleSeamTestOnly   = "test seams may only be assigned in a _test.go"
	RuleDrillTestOnly  = "the stub portal may only be imported by a _test.go"
	RuleSymlink        = "the scan does not follow symlinks, and Go does"
)

// seamNames are variables in internal/cred that exist so a test can inject a
// failure the kernel will not produce on demand (a no-op flock, a replaced
// inode, an armed drill seam). Assigning one from production code turns the boot
// proof into a no-op that no test would notice.
var seamNames = []string{"flock", "stillSameFile", "drillBlock", "drillRoot"}

// seamOwner is the one production function allowed to assign a seam: the setter
// the drill command calls after its path checks. The setter has to assign, so a
// rule that bans the assignment outright bans the feature; the question the rule
// can answer is which function the assignment is in. Everywhere else, a seam
// assigned by production is a daemon arming a proof it was never asked to arm —
// `drillRoot = "/"` makes KERYX_DRILL_PAUSE fire for every path on the machine.
const seamOwner = "EnableDrillSeam"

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
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		// filepath.WalkDir does not descend into a symlinked directory, while the
		// Go toolchain resolves an explicit import through one: a committed
		// directory symlink links a package the rules never read. Report instead of
		// following, because following needs loop detection and the tree has no
		// legitimate symlinks to preserve.
		if d.Type()&os.ModeSymlink != 0 {
			out = append(out, Violation{RuleSymlink, rel, 0, "symlink: resolve it into the tree or the rules cannot see through it"})
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, err := os.ReadFile(path)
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
	out = append(out, seamAssignments(rel, body)...)
	// Imports are decided by the parser, not by a line shape: a trailing
	// ``// noqa`` after an import spec defeats any "the line ends with a quote"
	// rule, and a text rule on the guard's own `const drillImport` flags itself.
	if !drillAllowed(rel) {
		out = append(out, drillImports(rel, body)...)
	}
	return out
}

// seamAssignments reports a production assignment to a seam outside seamOwner.
//
// A line rule cannot express this: `drillRoot = root` in the setter and
// `drillRoot = "/"` in an init function are the same shape, and the first one is
// the feature. The tree knows the enclosing function, so the rule asks it.
func seamAssignments(rel, body string) []Violation {
	if strings.HasSuffix(rel, "_test.go") {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, body, parser.SkipObjectResolution)
	if err != nil {
		var out []Violation
		for i, line := range strings.Split(body, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "//") && assignsSeam(line) {
				out = append(out, Violation{RuleSeamTestOnly, rel, i + 1, line})
			}
		}
		return out
	}
	v := &seamVisitor{fset: fset, rel: rel}
	ast.Walk(v, f)
	return v.out
}

// seamVisitor walks one file, remembering the innermost function, and reports an
// assignment to a seam made anywhere but seamOwner.
type seamVisitor struct {
	fset  *token.FileSet
	rel   string
	funcs []string
	push  []bool // whether this node pushed a name, so Visit(nil) pops the right one
	out   []Violation
}

func (v *seamVisitor) Visit(n ast.Node) ast.Visitor {
	if n == nil {
		last := len(v.push) - 1
		if v.push[last] {
			v.funcs = v.funcs[:len(v.funcs)-1]
		}
		v.push = v.push[:last]
		return nil
	}
	pushed := false
	switch x := n.(type) {
	case *ast.FuncDecl:
		name := x.Name.Name
		v.funcs = append(v.funcs, name)
		pushed = true
	case *ast.FuncLit:
		// An anonymous function is nobody's setter: a seam assigned in one is a
		// production assignment with the function name hidden from a text rule.
		v.funcs = append(v.funcs, "")
		pushed = true
	case *ast.AssignStmt:
		if v.owner() != seamOwner {
			for _, lhs := range x.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || !isSeam(id.Name) {
					continue
				}
				pos := v.fset.Position(id.Pos())
				v.out = append(v.out, Violation{
					RuleSeamTestOnly, v.rel, pos.Line,
					fmt.Sprintf("%s assigned in %s", id.Name, ownerOrInit(v.owner())),
				})
			}
		}
	}
	v.push = append(v.push, pushed)
	return v
}

// owner returns the innermost named function, or "" outside one.
func (v *seamVisitor) owner() string {
	if len(v.funcs) == 0 {
		return ""
	}
	return v.funcs[len(v.funcs)-1]
}

func ownerOrInit(owner string) string {
	if owner == "" {
		return "an anonymous function or package scope"
	}
	return owner
}

func isSeam(name string) bool {
	for _, s := range seamNames {
		if s == name {
			return true
		}
	}
	return false
}

// drillImports reports every import spec in body that names the stub portal.
func drillImports(rel, body string) []Violation {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, body, parser.SkipObjectResolution)
	if err != nil {
		// An unparseable file still has to fail the rule if the import is
		// visible. The prose fallback is deliberate: a false positive on broken
		// code is cheap, a linked stub in a release binary is not.
		var out []Violation
		for i, line := range strings.Split(body, "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "//") || !strings.Contains(t, drillPath) {
				continue
			}
			out = append(out, Violation{RuleDrillTestOnly, rel, i + 1, line})
		}
		return out
	}
	var out []Violation
	for _, spec := range f.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			path = spec.Path.Value
		}
		if path != drillPath {
			continue
		}
		out = append(out, Violation{RuleDrillTestOnly, rel, fset.Position(spec.Pos()).Line, spec.Path.Value})
	}
	return out
}

// assignsSeam reports a `name =` assignment anywhere on the line, but not the
// `var name =` that declares the seam, not `==`, and not a field of something
// else. Mid-line matters: `func init() { flock = noop }` is an assignment.
//
// It is the fallback for a file the parser cannot read. For a file it can,
// seamAssignments uses the syntax tree, because only the tree knows which
// function an assignment is in.
func assignsSeam(line string) bool {
	for _, name := range seamNames {
		for from := 0; ; {
			j := strings.Index(line[from:], name)
			if j < 0 {
				break
			}
			at := from + j
			from = at + len(name)
			if at > 0 {
				prev := line[at-1]
				if isIdentChar(prev) || prev == '.' {
					continue
				}
			}
			rest := strings.TrimLeft(line[from:], " \t")
			if !strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "==") {
				continue
			}
			if strings.HasSuffix(strings.TrimSpace(line[:at]), "var") {
				continue
			}
			return true
		}
	}
	return false
}

func isIdentChar(b byte) bool {
	return b == '_' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}

// drillPath is the stub portal. A production binary that linked it would ship a
// second token endpoint, which is the one thing this repository must not do.
//
// The rule compares the decoded import path, not the spelling: Go accepts a raw
// string literal as an import path, so `import ` + "`" + drillPath + "`" + ` resolves the
// same package while an exact-match-on-drillImport rule sees a different string.
const drillPath = "github.com/10xdev4u-alt/keryx/internal/drill"

// drillAllowed reports whether a file may import the stub: its own tree (the
// stub's tests and stubd) and any `_test.go`.
//
// internal/guard is deliberately absent. Allowing it looked harmless and was
// not: a one-line re-export there links the stub into the release binary while
// every rule in this file stays green.
func drillAllowed(rel string) bool {
	return strings.HasPrefix(rel, filepath.Join("internal", "drill")+string(filepath.Separator)) ||
		strings.HasSuffix(rel, "_test.go")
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
