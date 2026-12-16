// Command stubd runs the stub Nous Portal as a process, so a crash drill can be
// a shell script: kill keryx, restart it, and read the POST count from
// /drill/state instead of from a log line someone has to believe.
//
// It is not part of the keryx binary and nothing imports it in production.
//
//	stubd -addr 127.0.0.1:8687 -seed-from "$DRILL_HOME/.hermes/auth.json"
//
// Then, from the drill:
//
//	curl -s localhost:8687/drill/state             # posts, mode, fingerprints
//	curl -s 'localhost:8687/drill/mode?mode=hang'
//	curl -s localhost:8687/drill/release
//
// The startup line and /drill/state carry fingerprints, never tokens: a drill
// runs beside a live credential and its output ends up in issues and PRs.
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
	"time"

	"github.com/10xdev4u-alt/keryx/internal/drill"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8687", "listen address; must be loopback unless -allow-remote")
	allowRemote := flag.Bool("allow-remote", false, "listen on a non-loopback address (the stub has no auth)")
	mode := flag.String("mode", "rotate", "rotate, 500, 500after, 428, edge403, deny403, hang")
	seedFrom := flag.String("seed-from", "", "authority file whose providers.nous tokens seed the chain")
	access := flag.String("seed-access", "", "seed access token (fake values only; see -seed-from)")
	refresh := flag.String("seed-refresh", "", "seed refresh token (fake values only; see -seed-from)")
	flag.Parse()

	if err := run(*addr, *allowRemote, *mode, *seedFrom, *access, *refresh); err != nil {
		fmt.Fprintf(os.Stderr, "stubd: %v\n", err)
		os.Exit(1)
	}
}

func run(addr string, allowRemote bool, mode, seedFrom, access, refresh string) error {
	m, ok := drill.ParseMode(mode)
	if !ok {
		return fmt.Errorf("unknown mode %q", mode)
	}
	if err := checkAddr(addr, allowRemote); err != nil {
		return err
	}

	portal := drill.NewPortal()
	portal.SetMode(m)

	switch {
	case seedFrom != "":
		a, r, err := readAuthority(seedFrom)
		if err != nil {
			return fmt.Errorf("seed from %s: %w", seedFrom, err)
		}
		portal.Seed(a, r)
	case refresh != "":
		// A token on a command line is visible in ps. It is allowed for a fake
		// value in a script's own heredoc, not for a live credential.
		if access == "" {
			access = "drill-access-seed"
		}
		portal.Seed(access, refresh)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// The drill is loopback and short-lived, but a ReadHeaderTimeout costs nothing
	// and bounds a connection a killed client never finished sending.
	srv := &http.Server{
		Handler:           portal,
		ReadHeaderTimeout: 5 * time.Second,
	}

	// One line on stdout so a script can capture the port without guessing,
	// carrying fingerprints so the line is safe to paste into a PR.
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return err
	}
	state := portal.State()
	line, err := json.Marshal(map[string]any{
		"url":        "http://" + ln.Addr().String(),
		"port":       port,
		"mode":       state.Mode,
		"access_fp":  state.AccessFingerprint,
		"refresh_fp": state.RefreshFingerprint,
	})
	if err != nil {
		return err
	}
	fmt.Println(string(line))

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

// checkAddr refuses a non-loopback listen address unless the caller said it was
// deliberate. The stub has no authentication and answers /drill/mode and
// /drill/release to anyone who can reach it.
//
// "localhost" is accepted by name: net.ParseIP returns nil for it, so a plain
// ParseIP rule refused the most natural spelling of a loopback address and said
// something untrue about it.
func checkAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if allowRemote {
		return nil
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("addr %q is not loopback; pass -allow-remote if that is deliberate", addr)
	}
	return nil
}

// readAuthority reads providers.nous from a keryx/Hermes authority file. It reads
// the file rather than taking the token as an argument so the token does not
// appear in the process table.
func readAuthority(path string) (access, refresh string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	var doc struct {
		Providers struct {
			Nous struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			} `json:"nous"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", "", err
	}
	if doc.Providers.Nous.RefreshToken == "" {
		return "", "", fmt.Errorf("providers.nous.refresh_token is empty")
	}
	return doc.Providers.Nous.AccessToken, doc.Providers.Nous.RefreshToken, nil
}
