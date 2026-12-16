// Command keryx owns one Nous Portal credential and serves it on loopback.
//
// The serving subcommands are still unimplemented: the stub portal and the
// crash drills (M1) land before anything that can spend a rotating token.
// `drill` is real, and it is how docs/runbook/drill.md kills the refresh at each
// instant that costs a token.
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
  keryx status  [--json] [--drill]
  keryx watch
  keryx drill   refresh --drill --portal-url URL [--json]
  keryx drill   boot [--json]                    (docs/runbook/drill.md)
  keryx help

Not implemented yet: login (M2), serve (M3), status and watch (M4).
See docs/plan/PLAN.md §12 for the phase order.`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, out io.Writer) int {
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
		return runDrill(args[1:], out, os.Stderr)
	case "login", "serve", "status", "watch":
		fmt.Fprintf(out, "keryx %s: not implemented in M0 (see docs/plan/PLAN.md §12)\n", args[0])
		return 4
	default:
		fmt.Fprintf(out, "keryx: unknown command %q\n\n%s\n", args[0], usage)
		return 4
	}
}
