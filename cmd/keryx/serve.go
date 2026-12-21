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
	"sync"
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
//
// The two hosts are separate and confusing them is a credential leak: a refresh
// POST carries the single-use refresh token in a header, and its endpoint lives
// on the portal, not on the inference API. defaultPortalURL lives in login.go
// because that is where the flow that mints the credential names it, and one
// constant must serve both.
const defaultInferenceURL = "https://inference-api.nousresearch.com"

// refreshGrace bounds the wait for an in-flight refresh after the HTTP drain. It
// is the refresher's own POST timeout (cred.DefaultPostTimeout), so a POST that
// was already running when the stop began gets the full time the refresher would
// have given it. With the ten-second drain this stays inside systemd's
// ninety-second stop timeout. A refresh that is also waiting out the 30 s
// authority lock can still exceed the budget; if systemd's stop timeout ends the
// process first, the journal keeps the successor from re-posting.
const refreshGrace = cred.DefaultPostTimeout

// tickerEvery is how often serve checks whether the credential has entered the
// refresher's ten-minute window. Minute granularity puts the proactive refresh
// between nine and ten minutes before expiry; cred.Refresher decides whether a
// tick is actually due, so a fresh credential costs one check, not a POST.
const tickerEvery = time.Minute

const serveUsage = `usage:
  keryx serve [--addr 127.0.0.1:8686]
  keryx serve --drill --portal-url http://127.0.0.1:8687 [--addr 127.0.0.1:8686]

Binds one loopback address and serves the credential in ~/.hermes/auth.json to
OpenAI-compatible clients. A journal left by a crashed refresh is resolved before
the port opens: an answer is replayed, and a POST that may have been received is
reported and never repeated.

The process holds <state-dir>/owner.lock for its whole life. A second serve in
the same state directory exits 3, because two daemons would race the journal and
the witness and neither would be the one to stop.

The inference endpoint and the portal are fixed in production, so a refresh
token cannot reach a host nobody vetted. --portal-url is refused without --drill,
even for loopback and plaintext URLs. --drill requires --portal-url to name a
loopback stub and needs the throwaway sandbox docs/runbook/drill.md builds; both
the forwarded requests and the refresh POST then go to that stub.`

func runServe(args []string, out, errOut io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServeContext(ctx, args, out, errOut)
}

// runServeContext is runServe with the signal context supplied, so a test can
// drive the real flag path and stop it without signaling the test process.
func runServeContext(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("keryx serve", flag.ContinueOnError)
	fs.SetOutput(errOut)
	addr := fs.String("addr", "127.0.0.1:8686", "listen address; loopback only")
	drill := fs.Bool("drill", false, "run against a loopback stub in a throwaway sandbox")
	portalURL := fs.String("portal-url", "", "stub base URL for upstream and portal; requires --drill and loopback")
	if err := fs.Parse(args); err != nil {
		return 4
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "keryx serve: unexpected argument %q\n\n%s\n", fs.Arg(0), serveUsage)
		return 4
	}
	// Check the listen address before anything can be created or claimed. The
	// destination policy comes next, before drillPaths makes its state directory.
	if err := checkServeAddr(*addr); err != nil {
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		return 4
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		return 4
	}
	opt, err := serveWiring(home, *addr, *portalURL, *drill)
	if err != nil {
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		return 4
	}
	if *drill {
		root, _, _, code := drillPaths("serve", errOut)
		if code != 0 {
			return code
		}
		cred.EnableDrillSeam(root)
		defer cred.EnableDrillSeam("")
	}
	opt.out = out
	opt.errOut = errOut
	return serve(ctx, opt)
}

// checkServeAddr refuses a non-loopback bind before anything is created,
// claimed, or replayed. New validates the address the kernel chose (port 0 has
// no port until then), and that second check stays: this one is about not
// opening the socket at all.
func checkServeAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !proxy.IsLoopbackHost(host) {
		return fmt.Errorf("--addr %q is not loopback; use 127.0.0.1, ::1 or localhost", addr)
	}
	return nil
}

// serveWiring is the production wiring a real invocation hands to serve. Every
// other test injects serveOptions, so this is the one place a test can assert
// the hosts and paths a user actually gets. Without --drill both hosts are the
// compiled-in pair and any --portal-url is refused; under --drill the caller's
// loopback portal is required and is both the refresh portal and the inference
// upstream, because a drill's single stub stands in for both. Swapping the
// portal for the inference host here would send the refresh token to the wrong
// origin while every injected test stayed green.
func serveWiring(home, addr, portalOverride string, drill bool) (serveOptions, error) {
	if drill {
		resolved, err := cred.ResolvePortalURL(portalOverride, "", true)
		if err != nil {
			return serveOptions{}, err
		}
		stub, err := url.Parse(resolved)
		if err != nil {
			return serveOptions{}, err
		}
		upstream, portal := *stub, *stub
		return serveOptions{
			addr:     addr,
			upstream: &upstream,
			portal:   &portal,
			authPath: filepath.Join(home, ".hermes", "auth.json"),
			stateDir: cred.StateDir(home),
			drill:    true,
		}, nil
	}
	if portalOverride != "" {
		return serveOptions{}, fmt.Errorf("--portal-url requires --drill; production serve stays on %s so a refresh token cannot reach a host nobody vetted", defaultPortalURL)
	}
	upstream, err := url.Parse(defaultInferenceURL)
	if err != nil {
		return serveOptions{}, err
	}
	portal, err := url.Parse(defaultPortalURL)
	if err != nil {
		return serveOptions{}, err
	}
	return serveOptions{
		addr:     addr,
		upstream: upstream,
		portal:   portal,
		authPath: filepath.Join(home, ".hermes", "auth.json"),
		stateDir: cred.StateDir(home),
	}, nil
}

// serveOptions is the testable half of the command. Every path is explicit: the
// tests bind an ephemeral port and a temp authority, so nothing here reads the
// environment or the real home.
type serveOptions struct {
	addr string
	// upstream is what a request is forwarded to; portal is what a refresh POST
	// goes to. They are different hosts, and swapping them sends the refresh
	// token to the inference API, which must never see it.
	upstream *url.URL
	portal   *url.URL
	// drill selects the proxy-less portal and upstream clients and records
	// that wiring armed the drill seam inside a throwaway sandbox. Injected
	// tests leave it false; production does too.
	drill    bool
	authPath string
	stateDir string
	out      io.Writer
	errOut   io.Writer
	// ready is called once the listener is bound and the handler is built, with
	// the address the kernel actually chose.
	ready func(addr string)
	// stopGrace bounds the HTTP drain on shutdown. Zero means the production ten
	// seconds; a test that needs to reach the refresh wait sets it smaller.
	stopGrace time.Duration
	// refreshEvery is the proactive refresh ticker period. Zero means
	// tickerEvery (one minute); tests set it smaller to drive the ticker.
	refreshEvery time.Duration
	// lockWait and refreshTimeout override the refresher's defaults when
	// positive. Tests use them to make a contended lock fail fast; production
	// leaves them zero and gets the 30 s / 75 s defaults.
	lockWait       time.Duration
	refreshTimeout time.Duration
}

func serve(ctx context.Context, opt serveOptions) int {
	logger := log.New(opt.errOut, "keryx: ", log.LstdFlags|log.LUTC)

	// Refuse a non-loopback bind before anything is created, claimed, or
	// replayed. runServe checks this before drillPaths, and serve checks it
	// again for callers that inject serveOptions directly.
	if err := checkServeAddr(opt.addr); err != nil {
		fmt.Fprintf(opt.errOut, "keryx serve: %v\n", err)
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

	if opt.portal == nil {
		fmt.Fprintln(opt.errOut, "keryx serve: no portal URL; a refresh would have nowhere safe to POST")
		return 4
	}
	refresher := &cred.Refresher{
		AuthPath:  opt.authPath,
		StateDir:  opt.stateDir,
		PortalURL: opt.portal.String(),
		LockWait:  opt.lockWait,
		Timeout:   opt.refreshTimeout,
	}
	if opt.drill {
		// The stub is on loopback by design, and the environment proxy does not
		// exempt every local spelling --portal-url accepts.
		refresher.Client = cred.NewDrillClient()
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
	cfg := proxy.Config{
		Upstream: opt.upstream,
		Addr:     addr,
		Tokens:   source,
		Rotator:  source,
		Health:   source.Health,
		Logger:   logger,
	}
	if opt.drill {
		cfg.Client = proxy.NewDrillClient()
	}
	handler, err := proxy.New(cfg)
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

	// The ticker starts with the listener and is stopped by the same context.
	// A separate derived context also ends it on the listener-failure exit.
	// Shutdown waits for its work through refreshes, not through this goroutine.
	runCtx, stopBackground := context.WithCancel(ctx)
	defer stopBackground()
	go source.ticker(runCtx, opt.refreshEvery, logger)

	fmt.Fprintf(opt.out, "keryx: serving http://%s -> %s\n", addr, opt.upstream.Redacted())
	if opt.ready != nil {
		opt.ready(addr)
	}

	select {
	case <-ctx.Done():
		// Stop admitting refresh POSTs as soon as the stop is requested, not
		// only after the connection drain: a handler still winding down from the
		// drain that gets a 401 must not start a POST the process has already
		// stopped waiting for. The ticker is canceled by the same context.
		source.refreshes.close()
		stopBackground()
		logger.Printf("shutting down")
		grace := opt.stopGrace
		if grace <= 0 {
			grace = 10 * time.Second
		}
		shutdown, cancel := context.WithTimeout(context.Background(), grace)
		err := srv.Shutdown(shutdown)
		cancel()
		if err != nil {
			// A completion still running has had its time. Closing is the honest
			// end: a daemon restart is not a reason to hold the port.
			_ = srv.Close()
			logger.Printf("shutdown did not finish in %s; remaining connections closed", grace)
		}
		<-serveErr
		// The drain above is about connections. A refresh POST is deliberately
		// detached from the client that asked for it, so it can outlive both the
		// client and the drain; exiting here would leave a `sent` journal the
		// successor refuses to resolve, and once the old access token lapses
		// there is nothing left to serve. The gate is already closed (above);
		// wait lets the running refreshes record their answer, bounded so a stop
		// still ends inside systemd's ninety seconds.
		if !source.refreshes.wait(refreshGrace) {
			logger.Printf("shutdown: a refresh was still in flight after %s; its journal keeps the successor from re-posting", refreshGrace)
		}
		return 0
	case err := <-serveErr:
		// Close the gate before canceling the context, as on the signal path:
		// no tick may start a POST after the stop has begun on either exit.
		source.refreshes.close()
		stopBackground()
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}
		// The listener failed on its own. In-flight handlers may still hold a
		// refresh POST; the gate and wait apply on this exit too.
		if !source.refreshes.wait(refreshGrace) {
			logger.Printf("serve: a refresh was still in flight after %s; its journal keeps the successor from re-posting", refreshGrace)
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
	case errors.Is(err, cred.ErrWitnessUnreadable):
		// Nothing was sent, so this is not an unanswered POST: the witness is how
		// boot decides whether the authority on disk is a restore, and there is no
		// safe default for that question. Serving an authority that may be a
		// backup spends a token the portal has already retired.
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		fmt.Fprintln(errOut, "keryx serve: the credential witness cannot be read, so a restored authority cannot be ruled out; see docs/runbook/login.md")
		return 2
	case errors.Is(err, cred.ErrQuarantineUnreadable):
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		fmt.Fprintln(errOut, "keryx serve: the credential quarantine cannot be read, so a terminally refused grant cannot be ruled out; see docs/runbook/login.md")
		return 2
	case errors.Is(err, cred.ErrChallenge):
		fmt.Fprintf(errOut, "keryx serve: %v\n", err)
		fmt.Fprintln(errOut, "keryx serve: the portal requires a browser challenge on a path we need; this is a kill criterion in the plan — stop and investigate with docs/runbook/login.md")
		return 2
	case errors.Is(err, cred.ErrUnknownOutcome):
		logger.Printf("boot: %v", err)
		logger.Printf("boot: serving the on-disk token; a refresh POST may already have happened, so nothing will re-post")
		return 0
	case errors.Is(err, cred.ErrPossiblySpent):
		// An answered 5xx or unrecognised non-2xx is durable uncertainty, not
		// a failed boot: the on-disk access token may still work, and the
		// answered journal left in place makes every refresh refuse without
		// re-posting. The token source turns an expired token into a 503.
		logger.Printf("boot: %v", err)
		logger.Printf("boot: serving the on-disk token; the last refresh may have spent it, so nothing will re-post")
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
	// refreshes counts POSTs that are still running. They outlive the client on
	// purpose, so shutdown cannot learn about them from the connection drain.
	refreshes refreshes
}

func (d *diskCredential) AccessToken(context.Context) (proxy.Token, error) {
	c, err := cred.Read(d.authPath)
	if err != nil {
		return proxy.Token{}, err
	}
	// A terminal refusal quarantines the grant: serving its token would invite
	// a 401 and another POST of a token the portal already rejected.
	if err := cred.CheckQuarantine(c, d.stateDir); err != nil {
		return proxy.Token{}, err
	}
	// An expired token normally buys a 401 and then a refresh. A journal that
	// may describe an accepted POST forbids the refresh, and the runbook says
	// to serve nothing rather than invite a second redemption. Check that here,
	// not at boot: a peer rotation discards the journal while this process is
	// running, and a latched flag would keep answering 503 afterwards.
	if !c.ExpiresAt.After(d.now()) {
		if err := d.journalForbidsRefresh(c); err != nil {
			return proxy.Token{}, err
		}
	}
	return proxy.Token{Value: c.AccessToken, Chain: c.ChainID}, nil
}

// Refresh is the 401 half. It gives the refresher a context the client cannot
// cancel: the POST may already have spent the token, and a disconnect between
// the portal's write and ours turns a healthy rotation into an unknown journal.
// The refresher has its own bounds (30 s lock wait, 75 s POST), so detaching
// here does not create an unbounded goroutine. The failed handle's chain and
// token both travel to cred.Refresh, so a login that replaced the grant while
// the request was in flight is refused before anything can be POSTed.
func (d *diskCredential) Refresh(ctx context.Context, failed proxy.Token) (proxy.Token, error) {
	if !d.refreshes.enter() {
		return proxy.Token{}, errors.New("keryx is shutting down; no refresh was started")
	}
	defer d.refreshes.leave()
	c, _, err := d.refresher.Refresh(context.WithoutCancel(ctx), cred.Why401, cred.TokenHandle{Token: failed.Value, ChainID: failed.Chain})
	if err != nil {
		return proxy.Token{}, err
	}
	return proxy.Token{Value: c.AccessToken, Chain: c.ChainID}, nil
}

// errTickerClosed is returned by tickerRefresh when shutdown has closed the
// refresh gate; the ticker loop exits on it instead of logging.
var errTickerClosed = errors.New("ticker refresh refused: shutting down")

// ticker is the proactive half of the credential. It asks the refresher for a
// scheduled refresh on every tick and never decides due-ness itself: the
// refresher's ten-minute window is the single rule. A failed tick does not stop
// the loop; each distinct failure is logged once per streak and retried next
// tick, while requests keep using the on-disk token. A success or a changed
// grant resets the streak. ErrLocked is logged even when the token is not yet
// due because cred takes the lock before its due check; a peer lock therefore
// yields one line per lock cycle, bounded by the peer's refresh cadence.
//
// A ticker refusal that names a grant — ErrTerminal or ErrPossiblySpent (a 5xx
// or unrecognised non-2xx after the POST) — is not re-POSTed automatically for
// that refresh-token fingerprint. Terminal refusals are quarantined on disk;
// possibly-spent answers keep their answered journal on disk, so the suppression
// survives a restart and the 401 path refuses through the journal too. The skip
// is bound to the fingerprint cred reports from under its lock and clears only
// when a successful read shows the authority carries a different refresh token
// (a new login or peer rotation), which also makes the journal stale. When a
// stop is requested, a ready tick is dropped rather than admitted.
func (d *diskCredential) ticker(ctx context.Context, every time.Duration, logger *log.Logger) {
	if every <= 0 {
		every = tickerEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var skipFP, observedFP string
	logged := make(map[string]bool)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if ctx.Err() != nil {
				return
			}
			// Track the observed grant independently of suppression: a new
			// login or peer rotation starts a new failure streak even when the
			// previous tick's failure was a plain edge challenge.
			if c, readErr := cred.Read(d.authPath); readErr == nil {
				fp := cred.Fingerprint(c.RefreshToken)
				if observedFP != "" && fp != observedFP {
					logged = make(map[string]bool)
				}
				observedFP = fp
				if skipFP != "" && fp != skipFP {
					skipFP = ""
				}
			} else if skipFP != "" {
				// An unreadable authority is not a changed grant. Keep the
				// suppression: retrying the refused token would be worse.
				continue
			}
			if skipFP != "" {
				continue
			}
			err := d.tickerRefresh(ctx)
			if err == nil {
				logged = make(map[string]bool)
				continue
			}
			if errors.Is(err, errTickerClosed) {
				return
			}
			if fp, ok := cred.RejectedFingerprint(err); ok {
				skipFP = fp
			}
			if key := err.Error(); !logged[key] {
				logger.Printf("ticker: %v", err)
				logged[key] = true
			}
		}
	}
}

// tickerRefresh is the ticker's door to the same single-flight refresher and the
// same shutdown gate as a 401. The POST is detached from ctx for the same reason
// a 401's is: once sent, a portal answer must be recorded even while stopping.
// A tick that wakes after cancellation is refused before it can count itself.
func (d *diskCredential) tickerRefresh(ctx context.Context) error {
	if ctx.Err() != nil || !d.refreshes.enter() {
		return errTickerClosed
	}
	defer d.refreshes.leave()
	_, _, err := d.refresher.Refresh(context.WithoutCancel(ctx), cred.WhyTicker, cred.TokenHandle{})
	return err
}

// refreshes counts work that is still running, so a stop can wait for its last
// write instead of exiting between the POST and the journal. Closing the gate
// refuses new work: once shutdown has begun, a handler still unwinding from the
// connection drain must not start a POST the process has stopped waiting for.
//
// A mutex and a channel rather than sync.WaitGroup: an Add that races a Wait is
// a documented misuse of WaitGroup, and a handler can reach enter between the
// drain and the wait. The gate removes the late arrival, and the re-checking
// loop in wait handles a leaver closing the idle channel before the waiter
// wakes. A refresh that is already counted is left to finish.
type refreshes struct {
	mu      sync.Mutex
	n       int
	closing bool
	idle    chan struct{} // created at the first enter and closed when n returns to zero
}

// enter reports whether a refresh may start. Once close has been called it
// returns false for good.
func (b *refreshes) enter() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closing {
		return false
	}
	if b.n == 0 {
		b.idle = make(chan struct{})
	}
	b.n++
	return true
}

func (b *refreshes) leave() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.n--
	if b.n == 0 {
		close(b.idle)
		b.idle = nil
	}
}

// close shuts the gate to new refreshes. It does not wait; shutdown calls it
// when the stop is requested, before the connection drain begins.
func (b *refreshes) close() {
	b.mu.Lock()
	b.closing = true
	b.mu.Unlock()
}

// wait blocks until the counted refreshes have left, or the limit elapses. It
// reports whether it saw the count reach zero, so the caller can say which case
// the stop ended in.
func (b *refreshes) wait(limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	b.mu.Lock()
	for {
		if b.n == 0 {
			b.mu.Unlock()
			return true
		}
		idle := b.idle
		b.mu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		timer := time.NewTimer(remaining)
		select {
		case <-idle:
			timer.Stop()
		case <-timer.C:
			return false
		}
		b.mu.Lock()
	}
}

// journalForbidsRefresh returns the refusal an expired token earns, or nil when
// the journal does not block a refresh. It reports the two journal states that
// block a POST for this credential: a sent phase, and an answered possibly-spent
// answer (a 5xx or unrecognised non-2xx that did not rule out a spent token),
// both only for the same refresh-token chain. A journal for another chain
// describes a session that has ended, and Refresh discards it.
func (d *diskCredential) journalForbidsRefresh(c cred.Credential) error {
	j, ok, err := cred.ReadJournal(cred.JournalPath(d.stateDir))
	if err != nil || !ok {
		return nil
	}
	if j.RefreshFingerprint != cred.Fingerprint(c.RefreshToken) {
		return nil
	}
	// A journal ahead of the authority is the resolver's restore refusal; name
	// it as such rather than as an unanswered POST.
	if c.EpochSet && c.Epoch < j.Epoch {
		return fmt.Errorf("%w: the authority carries epoch %d but the refresh journal was sent at epoch %d; a backup or snapshot may have been restored", cred.ErrEpochRegressed, c.Epoch, j.Epoch)
	}
	// Mirror resolveJournalLocked's discard branch: the authority is at a later
	// epoch than this journal with the same refresh token, so a newer answer has
	// already been applied and the older journal is obsolete; there is nothing
	// to protect and the token is good to serve. Latching here would turn a
	// healthy credential into a permanent 503.
	if c.EpochSet && c.Epoch > j.Epoch {
		return nil
	}
	switch j.Phase {
	case cred.PhaseSent:
		return fmt.Errorf("%w: the access token expired with a refresh journal unresolved; a re-post could redeem it twice", cred.ErrUnknownOutcome)
	case cred.PhaseAnswered:
		if cred.JournalPossiblySpent(j) {
			// The same classification redeem and resolveJournalLocked use:
			// answered 5xx or unrecognised non-2xx is durable uncertainty.
			// Refuse safely, without echoing the answer body.
			return fmt.Errorf("%w: the access token expired after a refresh answer that did not rule out a spent token; a re-post could redeem it twice", cred.ErrUnknownOutcome)
		}
	}
	return nil
}
