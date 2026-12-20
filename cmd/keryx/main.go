// Command keryx owns one Nous Portal credential and serves it on loopback.
//
// `login`, `serve`, `drill` and `status` are real. `login` is the only way to
// mint a credential; `serve` is the one process that holds it; `drill` is how
// docs/runbook/drill.md kills a refresh at each instant that costs a token;
// `status` reads the same disk state without writing or refreshing. `watch`
// lands in M4.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set by the release build: -ldflags "-X main.version=v0.1.0".
var version = "0.1.0-dev"

const usage = `keryx — one binary that owns the Nous Portal credential

usage:
  keryx version
  keryx login   [--no-browser] [--paste] [--timeout 15m]
  keryx serve   [--addr 127.0.0.1:8686]
  keryx serve   --drill --portal-url URL [--addr 127.0.0.1:8686]
  keryx status  [--json]
  keryx watch
  keryx drill   refresh --drill --portal-url URL [--json]
  keryx drill   boot [--json]                    (docs/runbook/drill.md)
  keryx help

Not implemented yet: watch (M4).
See docs/plan/PLAN.md §12 for the phase order.`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(out, usage)
		return 0
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(out, "keryx %s\n", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprintln(out, usage)
		return 0
	case "drill":
		return runDrill(args[1:], out, errOut)
	case "login":
		return runLogin(args[1:], in, out, errOut)
	case "serve":
		return runServe(args[1:], out, errOut)
	case "status":
		return runStatus(args[1:], out, errOut)
	case "watch":
		fmt.Fprintf(out, "keryx %s: not implemented yet (see docs/plan/PLAN.md §12)\n", args[0])
		return 4
	default:
		fmt.Fprintf(out, "keryx: unknown command %q\n\n%s\n", args[0], usage)
		return 4
	}
}
