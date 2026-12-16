// Command stubd runs the stub Nous Portal as a process, so a crash drill can be
// a shell script: kill keryx, restart it, and read the POST count from
// /drill/state instead of from a log line someone has to believe.
//
// It is not part of the keryx binary and nothing imports it in production.
//
//	stubd -addr 127.0.0.1:8687 -mode rotate -seed-refresh drill-refresh-1
//
// Then, from the drill:
//
//	curl -s localhost:8687/drill/state           # posts, mode, tokens, revoked
//	curl -s 'localhost:8687/drill/mode?mode=hang'
//	curl -s localhost:8687/drill/release
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/10xdev4u-alt/keryx/internal/drill"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8687", "listen address")
	mode := flag.String("mode", "rotate", "rotate, 500, 428, edge403, deny403, hang")
	access := flag.String("seed-access", "", "seed access token (default: the stub's first generation)")
	refresh := flag.String("seed-refresh", "", "seed refresh token; must match the authority keryx is using")
	flag.Parse()

	if err := run(*addr, *mode, *access, *refresh); err != nil {
		fmt.Fprintf(os.Stderr, "stubd: %v\n", err)
		os.Exit(1)
	}
}

func run(addr, mode, access, refresh string) error {
	m, ok := drill.ParseMode(mode)
	if !ok {
		return fmt.Errorf("unknown mode %q", mode)
	}
	portal := drill.NewPortal()
	portal.SetMode(m)
	if refresh != "" {
		if access == "" {
			access = "drill-access-seed"
		}
		portal.Seed(access, refresh)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: portal}

	// One line on stdout so a script can capture the URL without guessing:
	// the port is 0 in a test, so bind first and ask the listener.
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return err
	}
	seedAccess, seedRefresh := portal.Tokens()
	line, err := json.Marshal(map[string]string{
		"url":     "http://" + ln.Addr().String(),
		"port":    port,
		"access":  seedAccess,
		"refresh": seedRefresh,
		"mode":    mode,
	})
	if err != nil {
		return err
	}
	fmt.Println(string(line))
	os.Stdout.Sync()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		srv.Close()
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
