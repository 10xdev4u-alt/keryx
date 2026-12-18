// `keryx serve`: the daemon. One process, one state directory, one port.
//
// Everything before this file is a part: the credential store, the single-flight
// refresher, and the proxy handler. This is the wiring, and the wiring is where
// the promises become true or not: a journal is replayed before the port opens,
// the owner claim is taken before anything is written, and the token the proxy
// carries is read from the authority on every request so a peer's rotation is
// seen without a restart.
//
// The process is Unix-only in practice: the owner claim is a flock and the unit
// is systemd. Other targets compile and exit 4 with a clear message.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
	"github.com/10xdev4u-alt/keryx/internal/owner"
	"github.com/10xdev4u-alt/keryx/internal/proxy"
)

// defaultInferenceURL is the host the stored access token is a bearer for
// (PLAN.md §2). It is not the portal: the portal mints credentials, and the
// inference API spends them. The command names production here, so internal/cred
// and internal/proxy stay runnable against a stub without knowing it.
const defaultInferenceURL = "https://inference-api.nousresearch.com"

const serveUsage = `usage:
  keryx serve [--addr 127.0.0.1:8686]

Binds one loopback address and serves the credential in ~/.hermes/auth.json to
OpenAI-compatible clients. A journal left by a crashed refresh is resolved before
the port opens: an answer is replayed, and a POST that may have been received is
reported and never repeated.

The process holds <state-dir>/owner.lock for its whole life. A second serve in
the same state directory exits 3, because two daemons would race the journal and
the witness and neither would be the one to stop.

The inference endpoint is fixed. A stub portal needs the drill work in #53; an
operator-chosen upstream is how a bearer token reaches a host nobody vetted.`

func runServe(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("keryx serve", flag.ContinueOnError)
	fs.SetOutput(errOut)
	addr := fs.String("addr", "127.0.0.1:8686", "listen address; loopback only")
	if err := fs.Parse(args); err != nil {
		return 4
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "keryx serve: unexpected argument %q\n\n%s\n", fs.Arg(0), serveUsage)
		return 4
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		return 4
	}
	upstream, err := url.Parse(defaultInferenceURL)
	if err != nil {
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		return 4
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, serveOptions{
		addr:     *addr,
		upstream: upstream,
		authPath: filepath.Join(home, ".hermes", "auth.json"),
		stateDir: cred.StateDir(home),
		out:      out,
		errOut:   errOut,
	})
}

// serveOptions is the testable half of the command. Every path is explicit: the
// tests bind an ephemeral port and a temp authority, so nothing here reads the
// environment or the real home.
type serveOptions struct {
	addr     string
	upstream *url.URL
	authPath string
	stateDir string
	out      io.Writer
	errOut   io.Writer
	// ready is called once the listener is bound and the handler is built, with
	// the address the kernel actually chose.
	ready func(addr string)
}

func serve(ctx context.Context, opt serveOptions) int {
	logger := log.New(opt.errOut, "keryx: ", log.LstdFlags|log.LUTC)

	// Refuse a non-loopback bind before anything is created, claimed, or
	// replayed. New validates the address the kernel chose (port 0 has no port
	// until then), and that second check stays: this one is about not opening
	// the socket at all.
	host, _, err := net.SplitHostPort(opt.addr)
	if err != nil || !proxy.IsLoopbackHost(host) {
		fmt.Fprintf(opt.errOut, "keryx serve: --addr %q is not loopback; use 127.0.0.1, ::1 or localhost\n", opt.addr)
		return 4
	}

	// The claim comes first. A second daemon must stop before replay: replay
	// writes the authority, and a losing process that replayed on its way out
	// would be a second writer after all.
	claimPath := owner.Path(opt.stateDir)
	claim, err := owner.Acquire(claimPath)
	if errors.Is(err, owner.ErrHeld) {
		if pid := owner.Holder(claimPath); pid > 0 {
			fmt.Fprintf(opt.errOut, "keryx serve: another keryx (pid %d) owns %s\n", pid, opt.stateDir)
		} else {
			fmt.Fprintf(opt.errOut, "keryx serve: another keryx owns %s\n", opt.stateDir)
		}
		fmt.Fprintln(opt.errOut, "keryx serve: stop that one; two daemons would race the same credential")
		return 3
	}
	if err != nil {
		fmt.Fprintf(opt.errOut, "keryx serve: %v\n", err)
		if errors.Is(err, owner.ErrUnsupported) {
			fmt.Fprintln(opt.errOut, "keryx serve: this platform cannot hold the one-owner claim; the daemon is Unix-only")
		}
		return 4
	}
	defer claim.Release()

	// A first install has no ~/.hermes directory, and the authority lock cannot
	// be opened inside one that does not exist. Read once first so that state is
	// reported as "log in" rather than as an unreadable authority: Replay takes
	// auth.lock, and its failure would be a confusing error about a lock file in
	// a directory that was never created.
	if _, err := cred.Read(opt.authPath); err != nil {
		fmt.Fprintf(opt.errOut, "keryx serve: %v\n", err)
		if errors.Is(err, cred.ErrAbsent) {
			fmt.Fprintln(opt.errOut, "keryx serve: there is no credential yet; run `keryx login`")
		} else {
			fmt.Fprintln(opt.errOut, "keryx serve: the authority cannot be read with confidence; see docs/runbook/login.md")
		}
		return 2
	}

	// The lock is only safety if it excludes someone. On a share without lockd
	// flock succeeds and excludes nobody; that is a startup refusal, not a
	// warning, because the journal and the witness are about to be written on
	// the strength of it. A peer mid-refresh is exit 5: restarting is the fix.
	if err := cred.ProveExclusion(opt.authPath, 0); err != nil {
		logger.Printf("boot: %v", err)
		code := lockExit(err)
		if code == 5 {
			logger.Printf("boot: another owner is refreshing; restarting is safe")
		} else {
			fmt.Fprintln(opt.errOut, "keryx serve: this filesystem does not provide working flock; move the authority to one that does")
		}
		return code
	}

	refresher := &cred.Refresher{
		AuthPath:  opt.authPath,
		StateDir:  opt.stateDir,
		PortalURL: opt.upstream.String(),
	}
	if code := boot(refresher, logger, opt.errOut); code != 0 {
		return code
	}

	ln, err := net.Listen("tcp", opt.addr)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			fmt.Fprintf(opt.errOut, "keryx serve: %v\n", err)
			fmt.Fprintln(opt.errOut, "keryx serve: that port is already in use; stop the other listener or choose --addr")
			return 3
		}
		fmt.Fprintf(opt.errOut, "keryx serve: bind %s: %v\n", opt.addr, err)
		return 4
	}
	defer ln.Close()

	source := &diskCredential{
		authPath:  opt.authPath,
		stateDir:  opt.stateDir,
		refresher: refresher,
		now:       time.Now,
	}
	addr := ln.Addr().String()
	handler, err := proxy.New(proxy.Config{
		Upstream: opt.upstream,
		Addr:     addr,
		Tokens:   source,
		Rotator:  source,
		Logger:   logger,
	})
	if err != nil {
		fmt.Fprintf(opt.errOut, "keryx serve: %v\n", err)
		return 4
	}
	// ReadHeaderTimeout bounds a client that opens a connection and stalls the
	// request line. There is no read or write deadline: a completion may think
	// for minutes, and a deadline here would turn a slow model into a failure.
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	fmt.Fprintf(opt.out, "keryx: serving http://%s -> %s\n", addr, opt.upstream.Redacted())
	if opt.ready != nil {
		opt.ready(addr)
	}

	select {
	case <-ctx.Done():
		logger.Printf("shutting down")
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := srv.Shutdown(shutdown)
		cancel()
		if err != nil {
			// A completion still running has had its ten seconds. Closing is
			// the honest end: a daemon restart is not a reason to hold the port.
			_ = srv.Close()
			logger.Printf("shutdown did not finish in 10s; remaining connections closed")
		}
		<-serveErr
		return 0
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}
		logger.Printf("serve: %v", err)
		return 5
	}
}

// lockExit maps the exclusion proof onto PLAN.md §7. A peer holding the lock is
// restartable (5); a filesystem whose lock excludes nobody is misuse (4), since
// no restart will change it.
func lockExit(err error) int {
	switch {
	case errors.Is(err, cred.ErrLocked), errors.Is(err, cred.ErrLockReplaced):
		return 5
	default:
		return 4
	}
}

// boot resolves a journal before the port opens, and returns PLAN.md §7's exit
// code when the daemon must not start.
//
// An unknown outcome is deliberately not fatal: the credential on disk may still
// be the one that works, and replacing it now would discard the only copy of the
// chain. The daemon serves it and never re-posts; the token source turns an
// expired-token-plus-journal into a 503 instead of an invitation to retry.
func boot(r *cred.Refresher, logger *log.Logger, errOut io.Writer) int {
	outcome, err := r.Replay()
	if err == nil {
		if outcome != cred.OutcomeNone {
			logger.Printf("boot: journal resolved as %s", outcome)
		}
		return 0
	}

	switch {
	case errors.Is(err, cred.ErrUnknownOutcome):
		logger.Printf("boot: %v", err)
		logger.Printf("boot: serving the on-disk token; a refresh POST may already have happened, so nothing will re-post")
		return 0
	case errors.Is(err, cred.ErrLocked), errors.Is(err, cred.ErrLockReplaced), errors.Is(err, cred.ErrRetryable):
		logger.Printf("boot: %v", err)
		logger.Printf("boot: another owner is refreshing; restarting is safe")
		return 5
	case errors.Is(err, cred.ErrNoLock), errors.Is(err, cred.ErrUnsupported):
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		fmt.Fprintln(errOut, "keryx serve: this filesystem does not provide working flock; move the authority to one that does")
		return 4
	}

	fmt.Fprintf(errOut, "keryx serve: %v\n", err)
	switch {
	case errors.Is(err, cred.ErrAbsent):
		fmt.Fprintln(errOut, "keryx serve: there is no credential yet; run `keryx login`")
	case errors.Is(err, cred.ErrTerminal):
		fmt.Fprintln(errOut, "keryx serve: the portal rejected the grant; run `keryx login`")
	case errors.Is(err, cred.ErrEpochRegressed), errors.Is(err, cred.ErrEpochExhausted):
		fmt.Fprintln(errOut, "keryx serve: the authority is older than one already applied, or its epoch cannot advance; see docs/runbook/login.md")
	default:
		fmt.Fprintln(errOut, "keryx serve: the authority cannot be read with confidence; see docs/runbook/login.md")
	}
	return 2
}

// diskCredential is the daemon's whole view of the credential: read the
// authority for a token, and recover a 401 through the single-flight refresher.
//
// Reading on every request is deliberate. The file is the coordination point
// between keryx and a peer (Hermes during the 30-day coexistence), and a cached
// access token would keep presenting the token a peer already rotated until the
// next restart. The read is a few kilobytes at most, once per request.
type diskCredential struct {
	authPath  string
	stateDir  string
	refresher *cred.Refresher
	now       func() time.Time
}

func (d *diskCredential) AccessToken(context.Context) (string, error) {
	c, err := cred.Read(d.authPath)
	if err != nil {
		return "", err
	}
	// An expired token normally buys a 401 and then a refresh. A journal that
	// may describe an accepted POST forbids the refresh, and the runbook says
	// to serve nothing rather than invite a second redemption. Check that here,
	// not at boot: a peer rotation discards the journal while this process is
	// running, and a latched flag would keep answering 503 afterwards.
	if !c.ExpiresAt.After(d.now()) && d.journalForbidsRefresh(c) {
		return "", fmt.Errorf("%w: the access token expired with a refresh journal unresolved; a re-post could redeem it twice", cred.ErrUnknownOutcome)
	}
	return c.AccessToken, nil
}

// Refresh is the 401 half. It gives the refresher a context the client cannot
// cancel: the POST may already have spent the token, and a disconnect between
// the portal's write and ours turns a healthy rotation into an unknown journal.
// The refresher has its own bounds (30 s lock wait, 75 s POST), so detaching
// here does not create an unbounded goroutine.
func (d *diskCredential) Refresh(ctx context.Context, failed string) (string, error) {
	c, _, err := d.refresher.Refresh(context.WithoutCancel(ctx), cred.Why401, failed)
	if err != nil {
		return "", err
	}
	return c.AccessToken, nil
}

// journalForbidsRefresh reports the one journal state that blocks a POST for
// this credential: a sent phase for the same refresh-token chain. A journal for
// another chain describes a session that has ended, and Refresh discards it.
func (d *diskCredential) journalForbidsRefresh(c cred.Credential) bool {
	j, ok, err := cred.ReadJournal(cred.JournalPath(d.stateDir))
	if err != nil || !ok {
		return false
	}
	return j.Phase == cred.PhaseSent && j.RefreshFingerprint == cred.Fingerprint(c.RefreshToken)
}
