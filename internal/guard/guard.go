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
var seamNames = []string{"flock", "stillSameFile", "drillBlock", "drillRoot", "statusAfterRead", "refreshAfterRead"}

// seamOwners is the one production assignment each seam may have: the setter
// the drill command calls after its path checks, in the file that declares it.
// The setter has to assign, so a rule that bans the assignment outright bans the
// feature; the question the rule can answer is which function the assignment is
// in. Everywhere else, a seam assigned by production is a daemon arming a proof
// it was never asked to arm — `drillRoot = "/"` makes KERYX_DRILL_PAUSE fire for
// every path on the machine.
//
// The file and the receiver are part of the key on purpose. Keyed on the name
// alone, `func (r *Refresher) EnableDrillSeam() { drillRoot = "/" }` in any other
// production file is a master key that builds and passes every test.
//
// The seams with no entry here (flock, stillSameFile, drillBlock) are _test.go
// only: production has no reason to assign one, so the rule does not offer a
// hole for it. Taking a seam's address (`p := &drillRoot; *p = v`) is reported
// too, because that assignment has no ident on the left for this map to look up.
var seamOwners = map[string]struct{ file, fn string }{
	"drillRoot": {file: filepath.Join("internal", "cred", "drill.go"), fn: "EnableDrillSeam"},
}

// seamPackage is the only package the seam names mean anything in. A file in
// another package may have its own `flock`; reporting it would be a false
// positive that teaches the reader to ignore the rule. It is the parsed package
// name rather than a path prefix: a prefix is relative to the tree being
// scanned, so scanning `internal/` would silently stop applying the rule.
const seamPackage = "cred"

// authEndpoint is the only path whose POST rotates the credential.
const authEndpoint = "/api/oauth/token"

// allowedEndpoint lists the packages that may mention the endpoint: the owner,
// the stub portal (test-only), and this package (the rule itself).
var allowedEndpoint = []string{
	filepath.Join("internal", "cred") + string(filepath.Separator),
	filepath.Join("internal", "drill") + string(filepath.Separator),
	filepath.Join("internal", "guard") + string(filepath.Separator),
}

// endpointAllowed reports whether rel may name the token endpoint.
//
// A _test.go anywhere may, because a test that stands up a fake portal has to
// recognize the path it answers, and the shipping binary is what the rule is
// about. The distinction is the file name, not the directory: allowlisting
// cmd/keryx would let the daemon's own production code POST a refresh next to
// the one already in internal/cred, which is the rule's whole subject.
func endpointAllowed(rel string) bool {
	if strings.HasSuffix(rel, "_test.go") {
		return true
	}
	for _, prefix := range allowedEndpoint {
		if strings.HasPrefix(rel, prefix) {
			return true
		}
	}
	return false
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
		// No package name is available, so this fallback is not package-scoped:
		// a broken file in an unrelated package can be reported. It fails
		// closed, which is the right direction for a rule about a credential.
		var out []Violation
		for i, line := range strings.Split(body, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "//") && assignsSeam(line) {
				out = append(out, Violation{RuleSeamTestOnly, rel, i + 1, line})
			}
		}
		return out
	}
	if f.Name.Name != seamPackage {
		return nil
	}
	v := &seamVisitor{fset: fset, rel: rel}
	ast.Walk(v, f)
	return v.out
}

// seamVisitor walks one file, remembering the innermost function, and reports an
// assignment to a seam made anywhere but its owner.
type seamVisitor struct {
	fset  *token.FileSet
	rel   string
	funcs []seamFunc
	push  []bool // whether this node pushed a name, so Visit(nil) pops the right one
	out   []Violation
}

// seamFunc is one enclosing function: its name, and whether it has a receiver.
type seamFunc struct {
	name   string
	method bool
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
		v.funcs = append(v.funcs, seamFunc{name: x.Name.Name, method: x.Recv != nil})
		pushed = true
	case *ast.FuncLit:
		// An anonymous function is nobody's setter: a seam assigned in one is a
		// production assignment with the function name hidden from a text rule.
		v.funcs = append(v.funcs, seamFunc{})
		pushed = true
	case *ast.AssignStmt:
		// `:=` declares a new local, which shadows the seam rather than arming
		// it; only `=` and `+=` are assignments to the package variable.
		if x.Tok != token.DEFINE {
			for _, lhs := range x.Lhs {
				v.checkAssigned(lhs)
			}
		}
	case *ast.RangeStmt:
		// `for _, drillRoot = range xs` is an assignment the AssignStmt case
		// never sees: the statement is a RangeStmt, and its targets are Key and
		// Value rather than Lhs.
		if x.Tok == token.ASSIGN {
			v.checkAssigned(x.Key)
			v.checkAssigned(x.Value)
		}
	case *ast.IncDecStmt:
		// flock++ is an assignment with no `=` for the other cases to see. No
		// current seam compiles with one, but the rule is about what the file
		// says, not about what this version of the package happens to type-check.
		v.checkAssigned(x.X)
	case *ast.UnaryExpr:
		id, ok := x.X.(*ast.Ident)
		if x.Op == token.AND && ok && isSeam(id.Name) {
			v.report(id.Pos(), fmt.Sprintf("the address of %s is taken in %s; assign it where its owner can see it", id.Name, describeOwner(v.owner())))
		}
	}
	v.push = append(v.push, pushed)
	return v
}

// checkAssigned reports expr if it is a seam assigned outside its owner.
func (v *seamVisitor) checkAssigned(expr ast.Expr) {
	id, ok := expr.(*ast.Ident)
	if !ok || !isSeam(id.Name) || v.mayAssign(id.Name) {
		return
	}
	v.report(id.Pos(), fmt.Sprintf("%s assigned in %s", id.Name, describeOwner(v.owner())))
}

// report appends one violation per line and rule: `drillRoot = &drillRoot` is
// two findings about the same statement, and a doubled line reads like a bug.
func (v *seamVisitor) report(pos token.Pos, text string) {
	line := v.fset.Position(pos).Line
	for _, got := range v.out {
		if got.Line == line {
			return
		}
	}
	v.out = append(v.out, Violation{RuleSeamTestOnly, v.rel, line, text})
}

// mayAssign reports whether this function is the seam's declared owner.
func (v *seamVisitor) mayAssign(seam string) bool {
	own, ok := seamOwners[seam]
	if !ok || v.rel != own.file {
		return false
	}
	inner := v.owner()
	return !inner.method && inner.name == own.fn
}

// owner returns the innermost function, zero outside one.
func (v *seamVisitor) owner() seamFunc {
	if len(v.funcs) == 0 {
		return seamFunc{}
	}
	return v.funcs[len(v.funcs)-1]
}

func describeOwner(owner seamFunc) string {
	switch {
	case owner.name == "":
		return "an anonymous function or package scope"
	case owner.method:
		return "method " + owner.name
	}
	return owner.name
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

func isReadOnlySurface(rel string) bool {
	return strings.HasPrefix(rel, filepath.Join("internal", "ui")+string(filepath.Separator)) ||
		strings.HasPrefix(rel, filepath.Join("internal", "watch")+string(filepath.Separator))
}
