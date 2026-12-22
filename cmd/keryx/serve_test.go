package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
	"github.com/10xdev4u-alt/keryx/internal/drill"
)

// hit is one request a fake portal saw. It records the bearer and the refresh
// header separately: a test about not refreshing must be able to say the token
// endpoint was never touched.
type hit struct {
	path    string
	auth    string
	refresh string
	body    string
}

type fakePortal struct {
	mu        sync.Mutex
	hits      []hit
	status    int
	refresh   string
	mitigated string // x-vercel-mitigated header value, when a test sets one
	// entered, when non-nil, is closed when a request arrives; hold, when
	// non-nil, blocks the answer until it is closed. Together they let a test
	// cancel serve while a request is certainly unanswered, instead of racing a
	// fixed sleep.
	entered chan struct{}
	hold    chan struct{}
	// onToken, when non-nil, runs inside a token POST before its captured answer
	// is written. A test uses it to change the authority while the refused POST
	// is still the grant under judgment.
	onToken func()
}

func (p *fakePortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.hits = append(p.hits, hit{
		path:    r.URL.Path,
		auth:    r.Header.Get("Authorization"),
		refresh: r.Header.Get("x-nous-refresh-token"),
		body:    string(body),
	})
	status, answer, mitigated := p.status, p.refresh, p.mitigated
	entered, hold, onToken := p.entered, p.hold, p.onToken
	p.entered = nil // close once, on the first held request
	p.mu.Unlock()

	if entered != nil {
		close(entered)
	}
	if hold != nil {
		<-hold
	}
	if r.URL.Path == "/api/oauth/token" {
		if onToken != nil {
			onToken()
		}
		w.Header().Set("Content-Type", "application/json")
		if mitigated != "" {
			w.Header().Set("x-vercel-mitigated", mitigated)
		}
		if status != 0 && status != http.StatusOK {
			// A portal can refuse the refresh itself; the test that forwards that
			// refusal sets the status here.
			if answer == "" {
				answer = `{"error":"server_error"}`
			}
			w.WriteHeader(status)
			io.WriteString(w, answer)
			return
		}
		if answer == "" {
			answer = `{"access_token":"tok-refreshed","refresh_token":"rt-refreshed","expires_in":3600}`
		}
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, answer)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	io.WriteString(w, `{"ok":true}`)
}

// newTokenEndpoint starts the credential portal on a server of its own. It is
// deliberately not the fake a test forwards upstream traffic to: serve once
// wired the refresher to the upstream, and one shared handler could not tell that
// leak from a correct POST.
func newTokenEndpoint(t *testing.T) (*fakePortal, *url.URL) {
	t.Helper()
	p := &fakePortal{}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, mustURL(t, srv.URL)
}

func (p *fakePortal) seen() []hit {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]hit(nil), p.hits...)
}

func (p *fakePortal) refreshPosts() int {
	n := 0
	for _, h := range p.seen() {
		if h.path == "/api/oauth/token" {
			n++
		}
	}
	return n
}

// setStatus changes the answer for later requests under the mutex, so a ticker
// test can move the portal from failing to healthy without a race.
func (p *fakePortal) setStatus(status int, refresh string) {
	p.mu.Lock()
	p.status, p.refresh = status, refresh
	p.mu.Unlock()
}

// setMitigated sets or clears x-vercel-mitigated for later token answers.
func (p *fakePortal) setMitigated(value string) {
	p.mu.Lock()
	p.mitigated = value
	p.mu.Unlock()
}

// syncBuffer is a log sink the serving goroutine may write while the test reads
// it under -race.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type runningServe struct {
	addr   string
	cancel context.CancelFunc
	done   chan int
	errOut *syncBuffer
}

func startServe(t *testing.T, opt serveOptions) *runningServe {
	t.Helper()
	if opt.out == nil {
		opt.out = io.Discard
	}
	buf := &syncBuffer{}
	opt.errOut = buf
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	opt.ready = func(addr string) { ready <- addr }
	done := make(chan int, 1)
	go func() { done <- serve(ctx, opt) }()

	select {
	case addr := <-ready:
		return &runningServe{addr: addr, cancel: cancel, done: done, errOut: buf}
	case code := <-done:
		cancel()
		t.Fatalf("serve exited %d before it was ready:\n%s", code, buf.String())
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatalf("serve never became ready:\n%s", buf.String())
	}
	return nil
}

func (s *runningServe) stop(t *testing.T) {
	t.Helper()
	s.cancel()
	select {
	case code := <-s.done:
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0:\n%s", code, s.errOut.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("serve did not stop:\n%s", s.errOut.String())
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// waitFor polls until the condition holds. It exists for the tests that must
// catch a goroutine mid-flight (a refresh POST, a request the drain will cut):
// the event has a beginning but no completion to wait on.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if !time.Now().Before(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// serveChainID is the chain marker the fixtures give an authority for one
// refresh token: rewriting with the same token stays one chain, while a new
// fixture token models a new login.
func serveChainID(refresh string) string {
	return "serve-" + cred.Fingerprint(refresh)
}

// writeAuthority writes the smallest valid authority. expires_at is RFC 3339,
// which is what cred.Parse requires.
func writeAuthority(t *testing.T, path, access, refresh string, expires time.Time) {
	t.Helper()
	writeAuthorityWithChain(t, path, access, refresh, expires, serveChainID(refresh))
}

func writeAuthorityWithChain(t *testing.T, path, access, refresh string, expires time.Time, chain string) {
	t.Helper()
	doc := fmt.Sprintf(
		`{"providers":{"nous":{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","scope":"inference:invoke","expires_at":%q,"credential_chain":%q}}}`,
		access, refresh, expires.UTC().Format(time.RFC3339), chain)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeAuthorityAtEpoch writes an authority that carries credential_epoch, so a
// test can put a journal's epoch on either side of the authority's.
func writeAuthorityAtEpoch(t *testing.T, path, access, refresh string, expires time.Time, epoch int64) {
	t.Helper()
	doc := fmt.Sprintf(
		`{"providers":{"nous":{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","scope":"inference:invoke","expires_at":%q,"credential_epoch":%d,"credential_chain":%q}}}`,
		access, refresh, expires.UTC().Format(time.RFC3339), epoch, serveChainID(refresh))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// rewriteAuthority replaces the file atomically, the way a peer's store does,
// so a serving read sees one document or the other and never half of each. A
// peer rotation preserves the current credential_chain; when the current file
// has no marker (legacy) the fixture chain is written.
func rewriteAuthority(t *testing.T, path, access, refresh string, expires time.Time) {
	t.Helper()
	chain := serveChainID(refresh)
	if c, err := cred.Read(path); err == nil && c.ChainID != "" {
		chain = c.ChainID
	}
	tmp := path + ".tmp"
	writeAuthorityWithChain(t, tmp, access, refresh, expires, chain)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func do(t *testing.T, addr, method, path, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// serveRefused runs serve on a context with a short deadline and writes its
// stderr into errOut. A refusal test whose refusal regresses would otherwise
// serve forever and hang the package until go test's own timeout; here the
// deadline fires and serve exits 0, so the code assertion fails with its
// message instead.
func serveRefused(t *testing.T, errOut *bytes.Buffer, opt serveOptions) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	opt.out = io.Discard
	opt.errOut = errOut
	return serve(ctx, opt)
}

func TestServeForwardsTheDiskToken(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, "home", ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr:     "127.0.0.1:0",
		upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth,
		stateDir: filepath.Join(dir, "state"),
	})
	defer s.stop(t)

	resp := do(t, s.addr, "POST", "/v1/chat/completions", `{"model":"x"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, readAll(t, resp.Body))
	}
	seen := portal.seen()
	if len(seen) != 1 {
		t.Fatalf("the portal saw %d requests, want 1", len(seen))
	}
	if seen[0].auth != "Bearer tok-a" {
		t.Fatalf("authorization = %q, want the disk token", seen[0].auth)
	}
	if seen[0].body != `{"model":"x"}` {
		t.Fatalf("body = %q", seen[0].body)
	}
	if token.refreshPosts() != 0 {
		t.Fatal("a valid disk token was refreshed")
	}
}

// TestServeBindsThePortItGates: the proxy's Host gate compares against the port
// the kernel chose, not the :0 in --addr. If serve passed the configured string,
// every request would be refused with host_not_allowed.
func TestServeBindsThePortItGates(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	_, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	defer s.stop(t)

	if _, port, err := net.SplitHostPort(s.addr); err != nil || port == "0" || port == "" {
		t.Fatalf("bound address = %q, want a real port", s.addr)
	}
	resp := do(t, s.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, readAll(t, resp.Body))
	}
}

func TestServeRefusesASecondOwner(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	_, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	state := filepath.Join(dir, "state")

	first := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer first.stop(t)

	// The second command runs asynchronously and is expected to return at once.
	// The timeout matters for the mutant: a serve that forgets the claim would
	// start a second daemon and block here instead of failing a comparison.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errOut := &syncBuffer{}
	codec := make(chan int, 1)
	go func() {
		codec <- serve(ctx, serveOptions{
			addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
			authPath: auth, stateDir: state,
			out: io.Discard, errOut: errOut,
		})
	}()
	select {
	case code := <-codec:
		if code != 3 {
			t.Fatalf("second serve exit = %d, want 3:\n%s", code, errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the second serve did not refuse an owned state directory:\n%s", errOut.String())
	}
	if !bytes.Contains([]byte(errOut.String()), []byte("owns")) {
		t.Fatalf("refusal = %q, want the owner named", errOut.String())
	}
	resp := do(t, first.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the first daemon stopped answering: %d", resp.StatusCode)
	}
}

// TestServeReadsTheAuthorityOnEveryRequest: during the 30-day coexistence Hermes
// can rotate auth.json. A cached token would keep presenting the spent one until
// a restart; a disk read sees the peer immediately and redeems nothing.
func TestServeReadsTheAuthorityOnEveryRequest(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	defer s.stop(t)

	if resp := do(t, s.addr, "GET", "/v1/models", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("first request: %d", resp.StatusCode)
	}
	rewriteAuthority(t, auth, "tok-peer", "rt-peer", time.Now().Add(time.Hour))
	if resp := do(t, s.addr, "GET", "/v1/models", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("second request: %d", resp.StatusCode)
	}

	seen := portal.seen()
	if len(seen) != 2 {
		t.Fatalf("the portal saw %d requests, want 2", len(seen))
	}
	if seen[0].auth != "Bearer tok-a" {
		t.Fatalf("first authorization = %q", seen[0].auth)
	}
	if seen[1].auth != "Bearer tok-peer" {
		t.Fatalf("second authorization = %q, want the peer's token", seen[1].auth)
	}
	if portal.refreshPosts() != 0 || token.refreshPosts() != 0 {
		t.Fatal("a peer rotation was refreshed instead of adopted")
	}
}

func TestServeReplaysAJournalAtBoot(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		AnsweredAt:         time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusOK,
		Body:               `{"access_token":"tok-replayed","refresh_token":"rt-b","expires_in":3600}`,
	})

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)

	stored, err := cred.Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AccessToken != "tok-replayed" {
		t.Fatalf("access token = %q, want the replayed answer", stored.AccessToken)
	}
	if !stored.EpochSet || stored.Epoch != 1 {
		t.Fatalf("epoch = %d (set %v), want 1", stored.Epoch, stored.EpochSet)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal still present after replay: ok=%v err=%v", ok, err)
	}

	if resp := do(t, s.addr, "GET", "/v1/models", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	seen := portal.seen()
	if len(seen) != 1 || seen[0].auth != "Bearer tok-replayed" {
		t.Fatalf("portal saw %+v, want one request with the replayed token", seen)
	}
	if portal.refreshPosts() != 0 || token.refreshPosts() != 0 {
		t.Fatal("replay POSTed")
	}
}

func TestServeKeepsASentJournalAndServes(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
	})

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)

	if resp := do(t, s.addr, "GET", "/v1/models", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want the unexpired token served", resp.StatusCode)
	}
	if portal.refreshPosts() != 0 || token.refreshPosts() != 0 {
		t.Fatal("a sent journal was re-POSTed")
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || !ok {
		t.Fatalf("the sent journal was removed: ok=%v err=%v", ok, err)
	}
}

// TestAnExpiredTokenWhoseSentJournalTheAuthorityOutranIsServed: resolveJournalLocked
// discards a sent journal at an earlier epoch than the authority's: a newer
// answer was applied at the later epoch without rotating the refresh token, so
// the older sent record is obsolete (a failed answered-journal write after a
// successful POST leaves exactly this state). The preflight must use the same
// rule; latching here would turn a healthy credential into a permanent 503.
func TestAnExpiredTokenWhoseSentJournalTheAuthorityOutranIsServed(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthorityAtEpoch(t, auth, "tok-a", "rt-a", time.Now().Add(-time.Minute), 2)
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              1,
		SentAt:             time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
	})

	source := &diskCredential{authPath: auth, stateDir: state, now: time.Now}
	token, err := source.AccessToken(context.Background())
	if err != nil {
		t.Fatalf("a journal the authority outran forbade the token: %v", err)
	}
	if token.Value != "tok-a" || token.Chain == "" {
		t.Fatalf("token = %+v, want the disk token with its chain", token)
	}
}

// TestAnExpiredTokenWithASentJournalAtItsEpochIsRefused: the same epoch means the
// POST may still have been accepted, so the token must not leave the process.
func TestAnExpiredTokenWithASentJournalAtItsEpochIsRefused(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthorityAtEpoch(t, auth, "tok-a", "rt-a", time.Now().Add(-time.Minute), 2)
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              2,
		SentAt:             time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
	})

	source := &diskCredential{authPath: auth, stateDir: state, now: time.Now}
	if _, err := source.AccessToken(context.Background()); !errors.Is(err, cred.ErrUnknownOutcome) {
		t.Fatalf("err = %v, want the unexpired-journal refusal", err)
	}
}

// TestAnExpiredTokenWithASentJournalForAnotherChainIsServed: the journal only
// blocks the chain whose single-use token it may have spent. A re-login leaves a
// journal for the old chain, and the new credential must still be served.
func TestAnExpiredTokenWithASentJournalForAnotherChainIsServed(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthorityAtEpoch(t, auth, "tok-a", "rt-a", time.Now().Add(-time.Minute), 2)
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              2,
		SentAt:             time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-other"),
	})

	source := &diskCredential{authPath: auth, stateDir: state, now: time.Now}
	token, err := source.AccessToken(context.Background())
	if err != nil {
		t.Fatalf("a journal for another chain forbade the new credential: %v", err)
	}
	if token.Value != "tok-a" || token.Chain == "" {
		t.Fatalf("token = %+v, want the disk token with its chain", token)
	}
}

// TestAnExpiredTokenWithAJournalAheadOfTheAuthorityIsARestoreRefusal: a journal
// sent at a later epoch than the authority is the resolver's restore state, not
// an unanswered POST on this authority. It still refuses, and says which one.
func TestAnExpiredTokenWithAJournalAheadOfTheAuthorityIsARestoreRefusal(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthorityAtEpoch(t, auth, "tok-a", "rt-a", time.Now().Add(-time.Minute), 1)
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              2,
		SentAt:             time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
	})

	source := &diskCredential{authPath: auth, stateDir: state, now: time.Now}
	if _, err := source.AccessToken(context.Background()); !errors.Is(err, cred.ErrEpochRegressed) {
		t.Fatalf("err = %v, want ErrEpochRegressed", err)
	}
}

func TestServeUnknownJournalAndExpiredTokenIs503(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-old", "rt-a", time.Now().Add(-time.Minute))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Hour),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
	})

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)

	resp := do(t, s.addr, "GET", "/v1/models", "")
	body := readAll(t, resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", resp.StatusCode, body)
	}
	if !bytes.Contains([]byte(body), []byte("credential_unavailable")) {
		t.Fatalf("body = %q, want the credential refusal", body)
	}
	if len(portal.seen()) != 0 || len(token.seen()) != 0 {
		t.Fatal("an expired token with a journal left this process")
	}
}

// TestServeBootServesAnAnsweredPossiblySpentJournal: an answered 5xx is durable
// uncertainty, not a fatal boot. Serve logs that the on-disk token is served
// and nothing re-posts, keeps the journal, and forwards with the unexpired
// token without a POST.
func TestServeBootServesAnAnsweredPossiblySpentJournal(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		AnsweredAt:         time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusInternalServerError,
		Body:               `{"error":"server_error"}`,
	})

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)

	if out := s.errOut.String(); !bytes.Contains([]byte(out), []byte("serving the on-disk token")) ||
		!bytes.Contains([]byte(out), []byte("nothing will re-post")) ||
		!bytes.Contains([]byte(out), []byte("last refresh may have spent it")) {
		t.Fatalf("boot log = %q, want the on-disk token served and no re-post named", out)
	}
	if resp := do(t, s.addr, "GET", "/v1/models", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want the unexpired token served", resp.StatusCode)
	}
	if portal.refreshPosts() != 0 || token.refreshPosts() != 0 {
		t.Fatal("an answered possibly-spent journal was re-POSTed")
	}
	seen := portal.seen()
	if len(seen) != 1 || seen[0].auth != "Bearer tok-a" {
		t.Fatalf("upstream saw %+v, want one request with the on-disk token", seen)
	}
	j, ok, err := cred.ReadJournal(cred.JournalPath(state))
	if err != nil || !ok || j.Phase != cred.PhaseAnswered || j.Status != http.StatusInternalServerError {
		t.Fatalf("journal = %+v ok=%v err=%v, want answered/500 kept", j, ok, err)
	}
}

// TestServeExpiredTokenWithPossiblySpentJournalIs503: once the access token has
// expired, a matching answered possibly-spent journal forbids inviting a 401
// refresh. The request gets 503 credential_unavailable, no upstream or token
// endpoint request happens, the journal stays, and no answer body is logged.
func TestServeExpiredTokenWithPossiblySpentJournalIs503(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-old", "rt-a", time.Now().Add(-time.Minute))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Hour),
		AnsweredAt:         time.Now().Add(-time.Hour),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusInternalServerError,
		Body:               `{"error":"server_error","error_description":"CANARY-BODY-NOT-LOGGED"}`,
	})

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)

	resp := do(t, s.addr, "GET", "/v1/models", "")
	body := readAll(t, resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", resp.StatusCode, body)
	}
	if !bytes.Contains([]byte(body), []byte("credential_unavailable")) {
		t.Fatalf("body = %q, want the credential refusal", body)
	}
	if len(portal.seen()) != 0 || token.refreshPosts() != 0 {
		t.Fatal("an expired token with an answered possibly-spent journal left this process")
	}
	if strings.Contains(s.errOut.String(), "CANARY-BODY-NOT-LOGGED") {
		t.Fatalf("daemon log echoed the journal body:\n%s", s.errOut.String())
	}
	if !strings.Contains(s.errOut.String(), "did not rule out a spent token") {
		t.Fatalf("daemon log = %q, want the possibly-spent refusal named", s.errOut.String())
	}
	j, ok, err := cred.ReadJournal(cred.JournalPath(state))
	if err != nil || !ok || j.Phase != cred.PhaseAnswered || j.Status != http.StatusInternalServerError {
		t.Fatalf("journal = %+v ok=%v err=%v, want answered/500 kept", j, ok, err)
	}
}

// TestServe401WithPossiblySpentJournalDoesNotPost: while the access token is
// still unexpired the daemon serves it, but an upstream 401 reaches Refresh,
// which refuses through the kept answered possibly-spent journal without a
// token POST. The original 401 is forwarded once, and the journal stays.
func TestServe401WithPossiblySpentJournalDoesNotPost(t *testing.T) {
	upstreamFake := &fakePortal{status: http.StatusUnauthorized}
	upstream := httptest.NewServer(upstreamFake)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		AnsweredAt:         time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusInternalServerError,
		Body:               `{"error":"server_error","error_description":"CANARY-BODY-NOT-LOGGED"}`,
	})

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)

	resp := do(t, s.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the original 401 after the refused refresh", resp.StatusCode)
	}
	if n := token.refreshPosts(); n != 0 {
		t.Fatalf("token endpoint saw %d POSTs on the 401 path, want 0", n)
	}
	if seen := upstreamFake.seen(); len(seen) != 1 || seen[0].auth != "Bearer tok-a" {
		t.Fatalf("upstream saw %+v, want one request with the on-disk token", seen)
	}
	if strings.Contains(s.errOut.String(), "CANARY-BODY-NOT-LOGGED") {
		t.Fatalf("daemon log echoed the journal body:\n%s", s.errOut.String())
	}
	if !strings.Contains(s.errOut.String(), "did not rule out a spent token") {
		t.Fatalf("daemon log = %q, want the possibly-spent refusal named", s.errOut.String())
	}
	j, ok, err := cred.ReadJournal(cred.JournalPath(state))
	if err != nil || !ok || j.Phase != cred.PhaseAnswered || j.Status != http.StatusInternalServerError {
		t.Fatalf("journal = %+v ok=%v err=%v, want answered/500 kept", j, ok, err)
	}
}

// TestAccessTokenChecksAnsweredPossiblySpentJournal covers the expired-token
// gate directly: a matching answered possibly-spent journal refuses, wrapping
// ErrUnknownOutcome without the body; a journal for another refresh token, one
// superseded by a later authority epoch, or a plain edge-retryable answer does
// not block the token; a journal ahead of the authority is the restore refusal.
func TestAccessTokenChecksAnsweredPossiblySpentJournal(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		authEpoch int64
		journal   cred.Journal
		wantErr   error
		wantToken string
	}{
		"matching 500 refuses": {
			authEpoch: 3,
			journal: cred.Journal{
				Phase: cred.PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: cred.Fingerprint("rt-a"), Status: http.StatusInternalServerError,
				Body: `{"error":"server_error","error_description":"CANARY-BODY-NOT-LOGGED"}`,
			},
			wantErr: cred.ErrUnknownOutcome,
		},
		"matching 404 refuses": {
			authEpoch: 3,
			journal: cred.Journal{
				Phase: cred.PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: cred.Fingerprint("rt-a"), Status: http.StatusNotFound, Body: `<html>not found</html>`,
			},
			wantErr: cred.ErrUnknownOutcome,
		},
		"stale fingerprint serves": {
			authEpoch: 3,
			journal: cred.Journal{
				Phase: cred.PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: cred.Fingerprint("rt-other"), Status: http.StatusInternalServerError, Body: `{}`,
			},
			wantToken: "tok-a",
		},
		"superseded epoch serves": {
			authEpoch: 4,
			journal: cred.Journal{
				Phase: cred.PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: cred.Fingerprint("rt-a"), Status: http.StatusInternalServerError, Body: `{}`,
			},
			wantToken: "tok-a",
		},
		"edge retryable serves": {
			authEpoch: 3,
			journal: cred.Journal{
				Phase: cred.PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: cred.Fingerprint("rt-a"), Status: http.StatusForbidden, Mitigated: "challenge", Body: ``,
			},
			wantToken: "tok-a",
		},
		"answered 200 serves": {
			authEpoch: 3,
			journal: cred.Journal{
				Phase: cred.PhaseAnswered, Epoch: 3, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: cred.Fingerprint("rt-a"), Status: http.StatusOK, Body: `{"access_token":"tok-next"}`,
			},
			wantToken: "tok-a",
		},
		"journal ahead is restore refusal": {
			authEpoch: 1,
			journal: cred.Journal{
				Phase: cred.PhaseAnswered, Epoch: 2, SentAt: now.Add(-time.Minute), AnsweredAt: now.Add(-time.Minute),
				RefreshFingerprint: cred.Fingerprint("rt-a"), Status: http.StatusInternalServerError, Body: `{}`,
			},
			wantErr: cred.ErrEpochRegressed,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			auth := filepath.Join(dir, ".hermes", "auth.json")
			state := filepath.Join(dir, "state")
			writeAuthorityAtEpoch(t, auth, "tok-a", "rt-a", now.Add(-time.Minute), tc.authEpoch)
			writeJournal(t, state, tc.journal)
			source := &diskCredential{authPath: auth, stateDir: state, now: time.Now}
			got, err := source.AccessToken(context.Background())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if got.Value != "" {
					t.Fatalf("token = %+v, want no token with a refusing journal", got)
				}
				if strings.Contains(err.Error(), "CANARY-BODY-NOT-LOGGED") {
					t.Fatalf("refusal echoed the journal body: %v", err)
				}
			} else if err != nil || got.Value != tc.wantToken {
				t.Fatalf("AccessToken = %+v, err=%v; want token %q", got, err, tc.wantToken)
			}
			if _, ok, jerr := cred.ReadJournal(cred.JournalPath(state)); jerr != nil || !ok {
				t.Fatalf("journal was removed or unreadable: ok=%v err=%v", ok, jerr)
			}
		})
	}
}

// TestPossiblySpentJournalClearsAfterPeerRotation: a peer rotation changes the
// refresh token on disk while preserving the chain. The old answered
// possibly-spent journal is stale, so an expired token is served by the new
// grant and a 401 refresh discards the journal and redeems the peer's token.
func TestPossiblySpentJournalClearsAfterPeerRotation(t *testing.T) {
	token, tokenURL := newTokenEndpoint(t)
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(-time.Minute))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		AnsweredAt:         time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusInternalServerError,
		Body:               `{"error":"server_error"}`,
	})
	source := &diskCredential{
		authPath: auth, stateDir: state, now: time.Now,
		refresher: &cred.Refresher{AuthPath: auth, StateDir: state, PortalURL: tokenURL.String()},
	}
	if _, err := source.AccessToken(context.Background()); !errors.Is(err, cred.ErrUnknownOutcome) {
		t.Fatalf("AccessToken before peer rotation err = %v, want ErrUnknownOutcome", err)
	}
	// rewriteAuthority preserves the existing chain marker and replaces the
	// refresh token, which is the peer rotation the resolver sees as stale.
	rewriteAuthority(t, auth, "tok-peer", "rt-peer", time.Now().Add(time.Hour))
	got, err := source.AccessToken(context.Background())
	if err != nil || got.Value != "tok-peer" {
		t.Fatalf("AccessToken after peer rotation = %+v, err=%v; want tok-peer served", got, err)
	}
	if token.refreshPosts() != 0 {
		t.Fatal("AccessToken POSTed during a peer rotation")
	}
	refreshed, err := source.Refresh(context.Background(), got)
	if err != nil || refreshed.Value != "tok-refreshed" {
		t.Fatalf("Refresh after peer rotation = %+v, err=%v; want the peer grant refreshed", refreshed, err)
	}
	seen := token.seen()
	if len(seen) != 1 || seen[0].refresh != "rt-peer" {
		t.Fatalf("token endpoint saw %+v, want one POST for rt-peer", seen)
	}
	if _, ok, jerr := cred.ReadJournal(cred.JournalPath(state)); jerr != nil || ok {
		t.Fatalf("journal after peer rotation refresh: ok=%v err=%v, want stale file removed", ok, jerr)
	}
}

func TestServeRefreshSurvivesClientDisconnect(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	source := &diskCredential{
		authPath: auth,
		stateDir: state,
		now:      time.Now,
		refresher: &cred.Refresher{
			AuthPath:  auth,
			StateDir:  state,
			PortalURL: upstream.URL,
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the client hung up before the credential was asked

	failed, err := source.AccessToken(context.Background())
	if err != nil {
		t.Fatalf("AccessToken: %v", err)
	}
	token, err := source.Refresh(ctx, failed)
	if err != nil {
		t.Fatalf("a client disconnect cancelled the refresh: %v", err)
	}
	if token.Value != "tok-refreshed" || token.Chain != failed.Chain {
		t.Fatalf("token = %+v, want the refreshed one on the same chain %q", token, failed.Chain)
	}
	stored, err := cred.Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AccessToken != "tok-refreshed" {
		t.Fatalf("the authority carries %q, want the refreshed token", stored.AccessToken)
	}
	seen := portal.seen()
	if len(seen) != 1 || seen[0].path != "/api/oauth/token" {
		t.Fatalf("portal saw %+v, want exactly one refresh POST", seen)
	}
	if seen[0].refresh != "rt-a" {
		t.Fatalf("refresh header = %q, want the disk token", seen[0].refresh)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal left behind: ok=%v err=%v", ok, err)
	}
}

func TestServeRefusesANonLoopbackAddress(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "0.0.0.0:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	if code != 4 {
		t.Fatalf("exit = %d, want 4:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("not loopback")) {
		t.Fatalf("output = %q", errOut.String())
	}
}

func TestServeRefusesAPortAlreadyInUse(t *testing.T) {
	// The listener occupies the port; serve's own bind is the failure under
	// test, so this socket stays open for the whole test.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: occupied.Addr().String(), upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	if code != 3 {
		t.Fatalf("exit = %d, want 3:\n%s", code, errOut.String())
	}
}

func TestServeWithoutACredentialIsExit2(t *testing.T) {
	dir := t.TempDir()
	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: filepath.Join(dir, ".hermes", "auth.json"),
		stateDir: filepath.Join(dir, "state"),
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("keryx login")) {
		t.Fatalf("output = %q, want the login hint", errOut.String())
	}
}

func writeJournal(t *testing.T, stateDir string, j cred.Journal) {
	t.Helper()
	if err := cred.WriteJournal(cred.JournalPath(stateDir), j); err != nil {
		t.Fatal(err)
	}
}

// TestRunServeWithoutAnAuthority: the command resolves ~/.hermes/auth.json and
// the state directory itself. A fresh home must exit 2 with the login hint, not
// create anything and not hold the port.
func TestRunServeWithoutAnAuthority(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KERYX_STATE_DIR", filepath.Join(home, ".local", "state", "keryx"))
	var errOut bytes.Buffer
	code := runServe([]string{"--addr", "127.0.0.1:0"}, io.Discard, &errOut)
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("keryx login")) {
		t.Fatalf("output = %q, want the login hint", errOut.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".hermes")); !os.IsNotExist(err) {
		t.Fatalf("serve created ~/.hermes before there was a credential: %v", err)
	}
}

func TestLockExitDistinguishesAPeerFromAFilesystem(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"peer holds the lock", fmt.Errorf("boot: %w", cred.ErrLocked), 5},
		{"the lock file was replaced", fmt.Errorf("boot: %w", cred.ErrLockReplaced), 5},
		{"flock excludes nobody", fmt.Errorf("boot: %w", cred.ErrNoLock), 4},
		{"unsupported platform", fmt.Errorf("boot: %w", cred.ErrUnsupported), 4},
		{"an unclassified failure", errors.New("open: permission denied"), 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := lockExit(tc.err); got != tc.want {
				t.Fatalf("lockExit(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

// TestServeRefusesACorruptJournal: an unreadable journal is the one state where
// boot cannot know whether a POST was accepted. Guessing "no" is the mistake that
// spends the token twice, so the daemon does not start.
func TestServeRefusesACorruptJournal(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cred.JournalPath(state), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A deadline keeps a regression that opens the port from hanging the package
	// until go test's own timeout; it exits 0 when the deadline fires instead.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var errOut bytes.Buffer
	code := serve(ctx, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: state, out: io.Discard, errOut: &errOut,
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("cannot be read with confidence")) {
		t.Fatalf("output = %q", errOut.String())
	}
}

// TestRunServeWithoutAHome: with no $HOME there is no authority path to build, so
// the command must say so rather than serve something derived from a guess.
func TestRunServeWithoutAHome(t *testing.T) {
	t.Setenv("HOME", "")
	var errOut bytes.Buffer
	if code := runServe([]string{"--addr", "127.0.0.1:0"}, io.Discard, &errOut); code != 4 {
		t.Fatalf("exit = %d, want 4:\n%s", code, errOut.String())
	}
	if errOut.Len() == 0 {
		t.Fatal("no explanation for a missing home directory")
	}
}

// TestServeRefusesACorruptAuthority: a file that does not parse is not "log in
// again". Overwriting it would destroy the evidence of what happened, and serve
// cannot know which grant it would be serving, so it exits 2 and points at the
// runbook a human follows.
func TestServeRefusesACorruptAuthority(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	if err := os.MkdirAll(filepath.Dir(auth), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auth, []byte(`{"providers":{"nous":`), 0o600); err != nil {
		t.Fatal(err)
	}

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("cannot be read with confidence")) {
		t.Fatalf("output = %q, want the unreadable-authority hint", errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("docs/runbook/login.md")) {
		t.Fatalf("output = %q, want the runbook", errOut.String())
	}
}

// TestServeStopsWhenAPeerHoldsTheAuthLock: ProveExclusion is only safety if the
// lock excludes someone. While a peer refreshes, serve must not boot and assume
// the lock is its own; exit 5 says "restart", and the unit does.
func TestServeStopsWhenAPeerHoldsTheAuthLock(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	started := make(chan struct{})
	release := make(chan struct{})
	peerDone := make(chan error, 1)
	go func() {
		peerDone <- cred.WithAuthLock(auth, 0, func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	defer func() {
		close(release)
		if err := <-peerDone; err != nil {
			t.Errorf("peer lock: %v", err)
		}
	}()

	// A peer-owned lock is refused by the exclusion proof, which tries once. A
	// serve that skipped the proof would wait out the refresher's 30-second lock
	// timeout instead, so the bound is what distinguishes "the lock excludes
	// someone" from "boots anyway and learns the same thing later".
	start := time.Now()
	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	elapsed := time.Since(start)
	if code != 5 {
		t.Fatalf("exit = %d, want 5 while a peer refreshes:\n%s", code, errOut.String())
	}
	if elapsed > 5*time.Second {
		t.Fatalf("a peer-owned lock took %s to refuse; the exclusion proof is what refuses it", elapsed)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("another owner is refreshing")) {
		t.Fatalf("output = %q, want the restart hint", errOut.String())
	}
}

// TestServeRefusesToStartOnAChallengeJournal: a durable 428 answer is the
// plan's kill criterion. Boot exits 2 naming the browser challenge instead of
// serving or re-POSTing it.
func TestServeRefusesToStartOnAChallengeJournal(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		AnsweredAt:         time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusPreconditionRequired,
		Body:               `{"error":"challenge_required"}`,
	})

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: state,
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("browser challenge")) {
		t.Fatalf("output = %q, want the browser challenge named", errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("kill criterion")) {
		t.Fatalf("output = %q, want the kill criterion named", errOut.String())
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || !ok {
		t.Fatalf("challenge journal ok=%v err=%v, want it kept", ok, err)
	}
}

// TestServeStopsOnATerminalJournal: a replayed answer the portal rejected is a
// sign-in, not a retry. Serving a credential the portal has already refused turns
// one clear 401 into a wall of them.
func TestServeStopsOnATerminalJournal(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		AnsweredAt:         time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusUnauthorized,
		Body:               `{"error":"invalid_grant","error_description":"refresh token revoked"}`,
	})

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: state,
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("run `keryx login`")) {
		t.Fatalf("output = %q, want the login hint", errOut.String())
	}
}

// TestServeReplies503WhenTheAuthorityDisappears: the file is read per request, so
// a peer that removes it is seen immediately. The daemon keeps its claim and its
// port; it simply has nothing to send.
func TestServeReplies503WhenTheAuthorityDisappears(t *testing.T) {
	portal := &fakePortal{}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	_, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	defer s.stop(t)

	if resp := do(t, s.addr, "GET", "/v1/models", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("first request: %d", resp.StatusCode)
	}
	if err := os.Remove(auth); err != nil {
		t.Fatal(err)
	}
	resp := do(t, s.addr, "GET", "/v1/models", "")
	body := readAll(t, resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", resp.StatusCode, body)
	}
	if !bytes.Contains([]byte(body), []byte(`"credential_unavailable"`)) {
		t.Fatalf("body = %q, want the credential refusal", body)
	}
	if len(portal.seen()) != 1 {
		t.Fatalf("the portal saw %d requests; a missing authority must never be sent", len(portal.seen()))
	}
}

// TestServeForwardsThe401WhenARefreshFails: when the refresh cannot mint a token,
// the client gets the portal's own refusal rather than a keryx-shaped guess, and
// nothing half-written lands in the authority.
func TestServeForwardsThe401WhenARefreshFails(t *testing.T) {
	portal := &fakePortal{status: http.StatusUnauthorized}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	// The token endpoint is a different host and the one that must refuse; a
	// shared fake would let a miswired POST pass as the right one.
	token, tokenURL := newTokenEndpoint(t)
	token.status = http.StatusUnauthorized
	token.refresh = `{"error":"server_error"}`

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	defer s.stop(t)

	resp := do(t, s.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the portal's 401", resp.StatusCode)
	}
	stored, err := cred.Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AccessToken != "tok-a" {
		t.Fatalf("access token = %q; a failed refresh must not write a credential", stored.AccessToken)
	}
	if token.refreshPosts() != 1 {
		t.Fatalf("the token endpoint saw %d POSTs, want exactly 1", token.refreshPosts())
	}
	if portal.refreshPosts() != 0 {
		t.Fatalf("the refresh token was sent to the inference host %d times", portal.refreshPosts())
	}
}

// TestServeDoesNotRefreshOverACorruptJournal: a journal that appears while the
// daemon is running is read by the refresh path, not only at boot. A corrupt one
// there means "the last POST is unknown", so the 401 is forwarded and nothing is
// re-posted; guessing would spend the single-use token twice.
func TestServeDoesNotRefreshOverACorruptJournal(t *testing.T) {
	portal := &fakePortal{status: http.StatusUnauthorized}
	upstream := httptest.NewServer(portal)
	defer upstream.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	// Expired, with no journal at boot: the 401 path is what this covers.
	writeAuthority(t, auth, "tok-old", "rt-a", time.Now().Add(-time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstream.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)

	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cred.JournalPath(state), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := do(t, s.addr, "GET", "/v1/models", "")
	body := readAll(t, resp.Body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the portal's 401: %s", resp.StatusCode, body)
	}
	if portal.refreshPosts() != 0 || token.refreshPosts() != 0 {
		t.Fatal("the daemon re-posted over an unreadable journal")
	}
}

func TestServeRefusesAnAddrWithoutAPort(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	if code != 4 {
		t.Fatalf("exit = %d, want 4:\n%s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatalf("a malformed --addr created the state directory: %v", err)
	}
}

func TestServeRefusesAnUnusablePort(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:99999", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	if code != 4 {
		t.Fatalf("exit = %d, want 4:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("bind")) {
		t.Fatalf("output = %q, want the bind failure", errOut.String())
	}
}

// TestServeRefreshesAtThePortalAndRetries: the refresh token is a secret for the
// credential portal, and the inference host is not that portal. A refresh that
// reaches the upstream would hand it a single-use secret; the retry proving the
// new bearer reached the upstream, while the only POST is on the token endpoint,
// is what pins the two destinations apart.
func TestServeRefreshesAtThePortalAndRetries(t *testing.T) {
	upstream := &fakePortal{status: http.StatusUnauthorized}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	defer s.stop(t)

	// The fake upstream refuses both attempts, so the client still sees 401; what
	// it means to test is which bearer the second attempt carried.
	if resp := do(t, s.addr, "GET", "/v1/models", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the upstream's 401", resp.StatusCode)
	}

	seen := upstream.seen()
	if len(seen) != 2 {
		t.Fatalf("the upstream saw %d requests, want the first and the retry", len(seen))
	}
	if seen[0].auth != "Bearer tok-a" {
		t.Fatalf("first authorization = %q, want the disk token", seen[0].auth)
	}
	if seen[1].auth != "Bearer tok-refreshed" {
		t.Fatalf("retry authorization = %q, want the portal's answer", seen[1].auth)
	}
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("the token endpoint saw %d POSTs, want 1", n)
	}
	if n := upstream.refreshPosts(); n != 0 {
		t.Fatalf("the refresh token reached the inference host %d times", n)
	}
	posts := token.seen()
	if len(posts) != 1 || posts[0].path != "/api/oauth/token" || posts[0].refresh != "rt-a" {
		t.Fatalf("token endpoint saw %+v, want one POST carrying the disk refresh token", posts)
	}
}

// TestServe401DoesNotRetryAfterALoginReplacesTheGrant is #55 end to end: the
// request is admitted with tok-a from one login, keryx login stores a new grant
// while the upstream is answering, and the old 401 reaches retry401. The proxy
// must forward that original 401 untouched: no second upstream request under
// the new token, and zero token POSTs even when the new grant is near expiry
// and the old code would have redeemed it.
func TestServe401DoesNotRetryAfterALoginReplacesTheGrant(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, tc := range []struct {
		name    string
		expires time.Duration
	}{
		{"fresh replacement", time.Hour},
		{"near-expiry replacement", time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &fakePortal{status: http.StatusUnauthorized}
			entered := make(chan struct{})
			hold := make(chan struct{})
			var release sync.Once
			unblock := func() { release.Do(func() { close(hold) }) }
			upstream.entered = entered
			upstream.hold = hold
			upstreamSrv := httptest.NewServer(upstream)
			defer upstreamSrv.Close()
			token, tokenURL := newTokenEndpoint(t)

			dir := t.TempDir()
			auth := filepath.Join(dir, ".hermes", "auth.json")
			state := filepath.Join(dir, "state")
			writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

			s := startServe(t, serveOptions{
				addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
				authPath: auth, stateDir: state,
			})
			defer s.stop(t)
			defer unblock()

			type result struct {
				status int
				body   string
			}
			done := make(chan result, 1)
			go func() {
				client := &http.Client{Timeout: 10 * time.Second}
				resp, err := client.Get("http://" + s.addr + "/v1/models")
				if err != nil {
					done <- result{status: -1, body: err.Error()}
					return
				}
				defer resp.Body.Close()
				done <- result{status: resp.StatusCode, body: readAll(t, resp.Body)}
			}()

			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the upstream never received the admitted request")
			}
			// The request is admitted with tok-a; replace the login before the
			// 401 goes back through retry401 -> Refresh.
			stored, err := cred.StoreLogin(auth, state, cred.Credential{
				AccessToken:  "tok-b",
				RefreshToken: "rt-b",
				ExpiresAt:    time.Now().Add(tc.expires),
			}, 0, time.Now())
			if err != nil {
				t.Fatalf("StoreLogin: %v", err)
			}
			unblock()

			var got result
			select {
			case got = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the client request never finished")
			}
			if got.status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want the original 401: %s", got.status, got.body)
			}
			seen := upstream.seen()
			if len(seen) != 1 {
				t.Fatalf("the upstream saw %d requests, want 1: the old request was replayed under the new login (%+v)", len(seen), seen)
			}
			if seen[0].auth != "Bearer tok-a" {
				t.Fatalf("first authorization = %q, want the old login's token", seen[0].auth)
			}
			if n := token.refreshPosts(); n != 0 {
				t.Fatalf("the token endpoint saw %d POSTs, want 0: the old 401 redeemed the new login's grant", n)
			}
			if n := upstream.refreshPosts(); n != 0 {
				t.Fatalf("the inference host saw %d refresh POSTs, want 0", n)
			}
			disk, err := cred.Read(auth)
			if err != nil {
				t.Fatal(err)
			}
			if disk.AccessToken != "tok-b" || disk.RefreshToken != "rt-b" || disk.ChainID != stored.ChainID {
				t.Fatalf("authority = %+v, want the replacement login untouched", disk)
			}
		})
	}
}

// TestServe401RetriesWithPeerRotationOnTheSameChain: a peer rotation that keeps
// the chain marker (as Hermes's in-place refresh does) between the admitted
// request and its 401 still adopts the peer's token and retries without a POST.
func TestServe401RetriesWithPeerRotationOnTheSameChain(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	upstream := &fakePortal{status: http.StatusUnauthorized}
	entered := make(chan struct{})
	hold := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(hold) }) }
	upstream.entered = entered
	upstream.hold = hold
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	defer s.stop(t)
	defer unblock()

	type result struct {
		status int
		body   string
	}
	done := make(chan result, 1)
	go func() {
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get("http://" + s.addr + "/v1/models")
		if err != nil {
			done <- result{status: -1, body: err.Error()}
			return
		}
		defer resp.Body.Close()
		done <- result{status: resp.StatusCode, body: readAll(t, resp.Body)}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream never received the admitted request")
	}
	// The peer rotates the same login chain while the request is in flight. Its
	// write does not name the chain id, like Hermes, and must preserve it.
	if err := cred.Write(auth, cred.Credential{
		AccessToken:  "tok-peer",
		RefreshToken: "rt-peer",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    time.Now().Add(time.Hour),
		Epoch:        1,
	}); err != nil {
		t.Fatalf("peer rotation: %v", err)
	}
	rotated, err := cred.Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.ChainID != serveChainID("rt-a") {
		t.Fatalf("peer rotation chain = %q, want %q preserved", rotated.ChainID, serveChainID("rt-a"))
	}
	upstream.setStatus(http.StatusOK, "")
	unblock()

	var got result
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the client request never finished")
	}
	if got.status != http.StatusOK {
		t.Fatalf("status = %d, want 200 after the same-chain retry: %s", got.status, got.body)
	}
	seen := upstream.seen()
	if len(seen) != 2 {
		t.Fatalf("the upstream saw %d requests, want the refused one and the retry", len(seen))
	}
	if seen[0].auth != "Bearer tok-a" || seen[1].auth != "Bearer tok-peer" {
		t.Fatalf("authorizations = %q then %q, want tok-a then the peer's token", seen[0].auth, seen[1].auth)
	}
	if n := token.refreshPosts(); n != 0 {
		t.Fatalf("the token endpoint saw %d POSTs, want 0: the peer rotation needed no refresh", n)
	}
}

// TestRefreshesCloseRefusesNewWorkWhileWaitRuns: close and wait are separate so
// shutdown can shut the gate when the stop is requested, before the connection
// drain finishes. A refresh already counted is still waited for; a new one is
// refused.
func TestRefreshesCloseRefusesNewWorkWhileWaitRuns(t *testing.T) {
	var b refreshes
	if !b.enter() {
		t.Fatal("enter refused before close")
	}
	b.close()
	if b.enter() {
		t.Fatal("enter succeeded after close")
	}
	if b.wait(20 * time.Millisecond) {
		t.Fatal("wait reported idle while a refresh was running")
	}
	b.leave()
	if !b.wait(time.Second) {
		t.Fatal("wait did not report idle after the refresh left")
	}
}

// TestServeRefusesToStartWithoutAPortal: the refresher cannot guess where the
// token endpoint is, and a default guess is how a refresh token reaches a host
// nobody vetted. A missing destination is a wiring bug, not a runtime condition.
func TestServeRefusesToStartWithoutAPortal(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"),
		authPath: auth, stateDir: filepath.Join(dir, "state"),
	})
	if code != 4 {
		t.Fatalf("exit = %d, want 4:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("portal")) {
		t.Fatalf("output = %q, want the missing destination named", errOut.String())
	}
}

// TestProductionWiringPinsTheTwoHosts: every other test injects serveOptions, so
// swapping the portal for the inference host in the one wiring line production
// uses would leave the suite green. Assert that boundary directly.
func TestProductionWiringPinsTheTwoHosts(t *testing.T) {
	opt, err := serveWiring("/home/example", "127.0.0.1:8686", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if opt.drill {
		t.Fatal("production wiring marked itself as a drill")
	}
	if got := opt.upstream.String(); got != defaultInferenceURL {
		t.Fatalf("upstream = %q, want the inference host %q", got, defaultInferenceURL)
	}
	if got := opt.portal.String(); got != defaultPortalURL {
		t.Fatalf("portal = %q, want the credential portal %q", got, defaultPortalURL)
	}
	if opt.upstream.String() == opt.portal.String() {
		t.Fatalf("upstream and portal are both %q; a refresh token would reach the inference host", opt.portal)
	}
	if want := filepath.Join("/home/example", ".hermes", "auth.json"); opt.authPath != want {
		t.Fatalf("authPath = %q, want %q", opt.authPath, want)
	}
	if want := cred.StateDir("/home/example"); opt.stateDir != want {
		t.Fatalf("stateDir = %q, want %q", opt.stateDir, want)
	}
}

// TestServeWiringRefusesAPortalOverrideWithoutDrill: production has no
// operator-chosen destination at all. The example default is refused too: the
// rule is no override, not "no unusual override".
func TestServeWiringRefusesAPortalOverrideWithoutDrill(t *testing.T) {
	for _, raw := range []string{
		"https://portal.nousresearch.com",
		"https://portal.example",
		"http://portal.example",
		"http://127.0.0.1:8687",
		"https://localhost:8687",
	} {
		t.Run(raw, func(t *testing.T) {
			_, err := serveWiring("/home/example", "127.0.0.1:8686", raw, false)
			if err == nil {
				t.Fatalf("serveWiring accepted --portal-url %q without --drill", raw)
			}
			if !strings.Contains(err.Error(), "--drill") {
				t.Fatalf("error = %q, want it to say --drill is required", err)
			}
		})
	}
}

// TestServeDrillWiringPointsBothAtTheStub: under --drill one loopback URL is
// both the refresh portal and the inference upstream, and only a loopback http
// or https destination is accepted.
func TestServeDrillWiringPointsBothAtTheStub(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8687",
		"https://localhost:8687",
		"http://LOCALHOST.:8687",
		"http://[::1]:8687",
		"http://0.0.0.0:8687",
	} {
		t.Run("accept "+raw, func(t *testing.T) {
			t.Setenv("KERYX_STATE_DIR", "")
			opt, err := serveWiring("/home/example", "127.0.0.1:8686", raw, true)
			if err != nil {
				t.Fatalf("serveWiring(%q, drill) = %v, want the loopback stub", raw, err)
			}
			if !opt.drill {
				t.Fatal("drill wiring did not mark the options as a drill")
			}
			if got := opt.upstream.String(); got != raw {
				t.Fatalf("upstream = %q, want the stub %q", got, raw)
			}
			if got := opt.portal.String(); got != raw {
				t.Fatalf("portal = %q, want the stub %q", got, raw)
			}
			if opt.authPath != filepath.Join("/home/example", ".hermes", "auth.json") {
				t.Fatalf("authPath = %q, want the sandbox authority", opt.authPath)
			}
			if want := cred.StateDir("/home/example"); opt.stateDir != want {
				t.Fatalf("stateDir = %q, want %q", opt.stateDir, want)
			}
		})
	}

	for _, raw := range []string{
		"",
		"https://portal.nousresearch.com",
		"http://portal.example",
		"http://10.0.0.5:8687",
		"ftp://127.0.0.1:8687",
		"http://user:pass@127.0.0.1:8687",
		"http://127.0.0.1:8687?x=1",
	} {
		t.Run("refuse "+raw, func(t *testing.T) {
			if _, err := serveWiring("/home/example", "127.0.0.1:8686", raw, true); err == nil {
				t.Fatalf("serveWiring(%q, drill) succeeded, want a refusal", raw)
			}
		})
	}
}

// TestServeRefusesAnUnreadableWitness: the witness is how boot tells an ordinary
// authority from a restored backup whose refresh token is spent. An unresolved
// POST may still be served, because the disk token may work and the journal stops
// a re-post; an unreadable witness answers a different question and has no safe
// default, so the port stays closed.
func TestServeRefusesAnUnreadableWitness(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "credential-epoch"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A deadline keeps a regression that opens the port from hanging the package
	// until go test's own timeout; it exits 0 when the deadline fires instead.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var errOut bytes.Buffer
	listened := false
	code := serve(ctx, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: state,
		out: io.Discard, errOut: &errOut,
		ready: func(string) { listened = true },
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if listened {
		t.Fatal("a listener opened for a witness the daemon cannot read")
	}
	if !bytes.Contains(errOut.Bytes(), []byte("witness cannot be read")) {
		t.Fatalf("output = %q, want the witness named", errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("docs/runbook/login.md")) {
		t.Fatalf("output = %q, want the runbook", errOut.String())
	}
}

// TestServeWaitsForAnInFlightRefreshOnStop: the refresh POST is detached from the
// client on purpose, so the connection drain does not wait for it. A stop that
// exits between the POST and the journal leaves a `sent` record the successor
// refuses to resolve, and once the old access token lapses the daemon has nothing
// to serve. The process must wait for the answer to be recorded.
func TestServeWaitsForAnInFlightRefreshOnStop(t *testing.T) {
	upstream := &fakePortal{status: http.StatusUnauthorized}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	// The answer is held until this test releases it. A sleep-based fake could
	// finish before the stop begins and let a missing wait pass.
	entered := make(chan struct{})
	token.entered = entered
	hold := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(hold) }) }
	// A t.Fatal below must not leave the fake server blocked in Cleanup's Close.
	defer unblock()
	token.hold = hold

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		// Short enough that the connection drain gives up while the POST is
		// still unanswered, so the refresh wait is the thing under test.
		stopGrace: 50 * time.Millisecond,
	})
	// A failed assertion must not leave serve holding the listener and owner
	// lock while the servers it depends on are closed. Cleanups run LIFO, so
	// this joins serve before newTokenEndpoint's Close runs.
	joined := false
	t.Cleanup(func() {
		s.cancel()
		if joined {
			return
		}
		select {
		case <-s.done:
		case <-time.After(10 * time.Second):
			t.Errorf("serve did not stop during cleanup:\n%s", s.errOut.String())
		}
	})

	// The client is expected to be cut by the drain; its outcome is not the point.
	client := &http.Client{Timeout: 5 * time.Second}
	go func() {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+s.addr+"/v1/models", nil)
		if err != nil {
			return
		}
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the refresh POST never reached the token endpoint")
	}

	s.cancel()
	// The drain expires after stopGrace. While the POST is held, serve must not
	// return; without the refresh wait it exits here and fails this assertion.
	select {
	case code := <-s.done:
		joined = true
		t.Fatalf("serve exited %d while a refresh was still in flight:\n%s", code, s.errOut.String())
	case <-time.After(250 * time.Millisecond):
	}

	unblock()
	select {
	case code := <-s.done:
		joined = true
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0:\n%s", code, s.errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop after the refresh was answered")
	}

	stored, err := cred.Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AccessToken != "tok-refreshed" {
		t.Fatalf("the authority carries %q; the process exited before the answer was recorded", stored.AccessToken)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal ok=%v err=%v, want the answer applied and unlinked", ok, err)
	}
}

// TestServeClosesTheRefreshGateWhenStopBegins: the gate must shut when the
// stop is requested, before the connection drain waits for handlers. Otherwise
// a request admitted before the stop can be held upstream, receive a 401 during
// the drain, and start a refresh POST after the process has stopped counting on
// waiting for it. The 401 is released only after the listener is closed (so the
// shutdown path has run); the connection is still draining under stopGrace.
func TestServeClosesTheRefreshGateWhenStopBegins(t *testing.T) {
	upstream := &fakePortal{status: http.StatusUnauthorized}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	hit := make(chan struct{})
	hold := make(chan struct{})
	upstream.entered = hit
	upstream.hold = hold
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		// Long enough that the handler is still draining when the 401 lands.
		stopGrace: 5 * time.Second,
	})
	joined := false
	t.Cleanup(func() {
		s.cancel()
		if joined {
			return
		}
		select {
		case <-s.done:
		case <-time.After(10 * time.Second):
			t.Errorf("serve did not stop during cleanup:\n%s", s.errOut.String())
		}
	})

	client := &http.Client{Timeout: 15 * time.Second}
	go func() {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+s.addr+"/v1/models", nil)
		if err != nil {
			return
		}
		if resp, err := client.Do(req); err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	select {
	case <-hit:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream request never arrived")
	}

	s.cancel()
	// The listener closes at the start of Shutdown, after the gate is shut. Poll
	// it closed rather than sleeping: this orders the release after close().
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", s.addr, 50*time.Millisecond)
		if err != nil {
			break
		}
		conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("serve never closed its listener after the stop")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(hold)

	select {
	case code := <-s.done:
		joined = true
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0:\n%s", code, s.errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	if n := token.refreshPosts(); n != 0 {
		t.Fatalf("the token endpoint saw %d POSTs after stop was requested; a handler in the drain started a refresh with the gate open", n)
	}
}

// TestAccessTokenRefusesAQuarantinedGrant: after a terminal refusal the grant
// is quarantined; serving its token would only invite a 401 and another POST.
// A login clears the quarantine and the replacement token is served.
func TestAccessTokenRefusesAQuarantinedGrant(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	token.setStatus(http.StatusBadRequest, `{"error":"invalid_grant"}`)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	source := &diskCredential{
		authPath: auth, stateDir: state, now: time.Now,
		refresher: &cred.Refresher{AuthPath: auth, StateDir: state, PortalURL: tokenURL.String()},
	}
	failed, err := source.AccessToken(context.Background())
	if err != nil {
		t.Fatalf("AccessToken before refusal: %v", err)
	}
	if _, err := source.Refresh(context.Background(), failed); !errors.Is(err, cred.ErrTerminal) {
		t.Fatalf("Refresh err = %v, want ErrTerminal", err)
	}
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs, want 1", n)
	}
	got, err := source.AccessToken(context.Background())
	if got.Value != "" || !errors.Is(err, cred.ErrTerminal) {
		t.Fatalf("AccessToken = %+v, %v; want the terminal quarantine refusal", got, err)
	}
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs after the quarantined access, want 1", n)
	}

	// A login replaces the grant and clears the quarantine; AccessToken now
	// serves the new token without any POST.
	if _, err := cred.StoreLogin(auth, state, cred.Credential{
		AccessToken:  "tok-b",
		RefreshToken: "rt-b",
		ExpiresAt:    time.Now().Add(time.Hour),
	}, 0, time.Now()); err != nil {
		t.Fatalf("StoreLogin: %v", err)
	}
	got, err = source.AccessToken(context.Background())
	if err != nil || got.Value != "tok-b" {
		t.Fatalf("AccessToken after login = %+v, %v; want tok-b", got, err)
	}
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("login caused a token POST: %d", n)
	}
}

// TestServeStopsServingAGrantAfterATerminalRefusal: a terminal refusal during
// serving quarantines the grant. The refusing request gets the portal's 401;
// later requests get 503 without touching the upstream or POSTing the rejected
// token again. A restart refuses at boot until a login replaces the grant.
func TestServeStopsServingAGrantAfterATerminalRefusal(t *testing.T) {
	upstream := &fakePortal{status: http.StatusUnauthorized}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	token.setStatus(http.StatusBadRequest, `{"error":"invalid_grant"}`)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	joined := false
	t.Cleanup(func() {
		s.cancel()
		if joined {
			return
		}
		select {
		case <-s.done:
		case <-time.After(10 * time.Second):
			t.Errorf("serve did not stop during cleanup:\n%s", s.errOut.String())
		}
	})

	resp := do(t, s.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the portal's 401 that triggered the refusal", resp.StatusCode)
	}
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs, want 1", n)
	}
	if q, ok, err := cred.ReadQuarantine(state); err != nil || !ok || q.RefreshFingerprint != cred.Fingerprint("rt-a") {
		t.Fatalf("quarantine = %+v ok=%v err=%v, want a record for rt-a", q, ok, err)
	}

	// The next request does not reach the upstream: the quarantined grant is
	// refused at the token source.
	resp = do(t, s.addr, "GET", "/v1/models", "")
	body := readAll(t, resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 after quarantine: %s", resp.StatusCode, body)
	}
	if !bytes.Contains([]byte(body), []byte("credential_unavailable")) {
		t.Fatalf("body = %q, want the credential refusal", body)
	}
	if seen := upstream.seen(); len(seen) != 1 {
		t.Fatalf("the upstream saw %d requests, want only the one that triggered the refusal", len(seen))
	}
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs for a quarantined grant", n)
	}

	// A fresh process refuses at boot, naming the login remedy.
	s.cancel()
	select {
	case code := <-s.done:
		joined = true
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0 during shutdown:\n%s", code, s.errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
	})
	if code != 2 {
		t.Fatalf("boot with a quarantined grant exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("portal rejected the grant")) {
		t.Fatalf("boot output = %q, want the terminal refusal named", errOut.String())
	}
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("boot POSTed a quarantined grant: %d", n)
	}
}

// TestServeRefusesAnUnreadableQuarantine: an unreadable quarantine cannot rule
// out a terminally refused grant, so boot exits 2 before opening the port.
func TestServeRefusesAnUnreadableQuarantine(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cred.QuarantinePath(state), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	var errOut bytes.Buffer
	code := serveRefused(t, &errOut, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, "http://127.0.0.1:1"), portal: mustURL(t, "http://127.0.0.1:2"),
		authPath: auth, stateDir: state,
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2:\n%s", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("quarantine cannot be read")) {
		t.Fatalf("output = %q, want the quarantine named", errOut.String())
	}
}

// TestTickerRefreshesTenMinutesBeforeExpiry: a credential already inside the
// refresher's ten-minute window is renewed by the ticker before any client
// request, so the first request pays no refresh latency and never lands on an
// expired token.
func TestTickerRefreshesTenMinutesBeforeExpiry(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	waitFor(t, "the ticker to refresh the expiring credential", func() bool { return token.refreshPosts() >= 1 })
	waitFor(t, "the refreshed authority on disk", func() bool {
		c, err := cred.Read(auth)
		return err == nil && c.AccessToken == "tok-refreshed"
	})
	waitFor(t, "the ticker's journal to be unlinked", func() bool {
		_, ok, err := cred.ReadJournal(cred.JournalPath(state))
		return err == nil && !ok
	})
	// The new token has an hour left; many more ticks must not POST again.
	time.Sleep(50 * time.Millisecond)
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs, want exactly 1", n)
	}
	if seen := upstream.seen(); len(seen) != 0 {
		t.Fatalf("the inference host saw %d requests before any client asked: %+v", len(seen), seen)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal ok=%v err=%v, want none after the ticker refresh", ok, err)
	}
}

// TestTickerLeavesAFreshCredentialAlone: outside the ten-minute window the
// ticker may look, but it must not POST.
func TestTickerLeavesAFreshCredentialAlone(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(30*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	waitFor(t, "the ticker goroutine to run", tickerOnStack)
	time.Sleep(100 * time.Millisecond) // many ticks
	if n := token.refreshPosts(); n != 0 {
		t.Fatalf("token endpoint saw %d POSTs with 30 minutes left, want 0", n)
	}
	if seen := upstream.seen(); len(seen) != 0 {
		t.Fatalf("the inference host saw %d requests, want 0", len(seen))
	}
	c, err := cred.Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessToken != "tok-a" {
		t.Fatalf("access token = %q, want the fresh disk token unchanged", c.AccessToken)
	}
}

// TestTickerKeepsServingWhenTheLockIsContended: a peer holding auth.lock makes
// the ticker's refresh fail with ErrLocked, and a 503 portal answer makes it
// fail with ErrRetryable. Each failure streak logs one line, the ticker retries
// on later ticks, and requests are answered from the disk token throughout.
func TestTickerKeepsServingWhenTheLockIsContended(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(30*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 20 * time.Millisecond,
		lockWait:     10 * time.Millisecond,
	})
	defer s.stop(t)

	// Hold the authority lock the way a peer refresh would.
	locked := make(chan struct{})
	release := make(chan struct{})
	peerDone := make(chan error, 1)
	go func() {
		peerDone <- cred.WithAuthLock(auth, 2*time.Second, func() error {
			close(locked)
			<-release
			return nil
		})
	}()
	select {
	case <-locked:
	case <-time.After(5 * time.Second):
		t.Fatal("could not hold the authority lock")
	}

	waitFor(t, "the ticker's lock refusal to be logged", func() bool {
		return strings.Contains(s.errOut.String(), "ticker: credential lock is held by another process")
	})
	time.Sleep(80 * time.Millisecond) // several ticks with the same refusal
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 1 {
		t.Fatalf("ticker log lines = %d, want 1 while the lock failure repeats:\n%s", got, s.errOut.String())
	}

	// Requests keep being served from the on-disk token while the lock is held.
	resp := do(t, s.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d while a peer held the lock: %s", resp.StatusCode, readAll(t, resp.Body))
	}
	if seen := upstream.seen(); len(seen) != 1 || seen[0].auth != "Bearer tok-a" {
		t.Fatalf("upstream saw %+v, want the current disk token", seen)
	}

	// Release the lock, move the credential into the refresh window, and make
	// the portal answer an edge challenge: an edge 429 is retryable before the
	// grant is touched, so it is logged once and retried.
	close(release)
	if err := <-peerDone; err != nil {
		t.Fatalf("peer lock: %v", err)
	}
	token.setMitigated("challenge")
	token.setStatus(http.StatusTooManyRequests, "")
	rewriteAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	waitFor(t, "the ticker's retryable refusal to be logged", func() bool {
		return strings.Contains(s.errOut.String(), "ticker: refresh refused temporarily: the edge challenged the refresh (status 429)")
	})
	time.Sleep(80 * time.Millisecond)
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 2 {
		t.Fatalf("ticker log lines = %d, want 2 (lock once, retryable once):\n%s", got, s.errOut.String())
	}
	resp = do(t, s.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d while the portal refused a retryable refresh: %s", resp.StatusCode, readAll(t, resp.Body))
	}

	// The portal recovers; the next tick succeeds and the rotated token lands.
	// Store the success before clearing mitigation so a tick cannot capture 429
	// without its header and misclassify the answer as possibly spent.
	token.setStatus(0, "")
	token.setMitigated("")
	waitFor(t, "the ticker to store the recovered portal answer", func() bool {
		c, err := cred.Read(auth)
		return err == nil && c.AccessToken == "tok-refreshed"
	})
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 2 {
		t.Fatalf("ticker log lines grew after recovery: %d:\n%s", got, s.errOut.String())
	}

	// A later failure after a success is a new streak and logs again.
	lockedAgain := make(chan struct{})
	releaseAgain := make(chan struct{})
	peerAgain := make(chan error, 1)
	go func() {
		peerAgain <- cred.WithAuthLock(auth, 2*time.Second, func() error {
			close(lockedAgain)
			<-releaseAgain
			return nil
		})
	}()
	select {
	case <-lockedAgain:
	case <-time.After(5 * time.Second):
		t.Fatal("could not hold the authority lock again")
	}
	waitFor(t, "a renewed failure streak to be logged", func() bool {
		return strings.Count(s.errOut.String(), "ticker: ") == 3
	})
	close(releaseAgain)
	if err := <-peerAgain; err != nil {
		t.Fatalf("second peer lock: %v", err)
	}
}

// TestTickerLogsEachDistinctFailureOncePerStreak: alternating edge 403 and 429
// challenges are one failure streak with two distinct errors, so each is logged
// once instead of a line per tick.
func TestTickerLogsEachDistinctFailureOncePerStreak(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()

	var hits atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("x-vercel-mitigated", "challenge")
		if hits.Add(1)%2 == 1 {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		io.WriteString(w, `{"error":"server_error"}`)
	}))
	t.Cleanup(tokenSrv.Close)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: mustURL(t, tokenSrv.URL),
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	waitFor(t, "both distinct failure texts to be logged", func() bool {
		out := s.errOut.String()
		return strings.Contains(out, "ticker: refresh refused temporarily: the edge challenged the refresh (status 403)") &&
			strings.Contains(out, "ticker: refresh refused temporarily: the edge challenged the refresh (status 429)")
	})
	time.Sleep(60 * time.Millisecond) // many more alternating ticks
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 2 {
		t.Fatalf("ticker log lines = %d, want 2 (one per distinct error):\n%s", got, s.errOut.String())
	}
}

// TestTickerResetsEdgeFailureLoggingWhenTheGrantChanges: a plain edge failure
// does not set the suppression skip, but a new grant is still a new failure
// streak and its identical edge refusal must be logged.
func TestTickerResetsEdgeFailureLoggingWhenTheGrantChanges(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	token.setMitigated("challenge")
	token.setStatus(http.StatusTooManyRequests, "")

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	waitFor(t, "the first grant's edge refusal to be logged", func() bool {
		return strings.Count(s.errOut.String(), "ticker: ") == 1
	})
	time.Sleep(40 * time.Millisecond) // repeated ticks stay at one line
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 1 {
		t.Fatalf("ticker log lines = %d, want 1:\n%s", got, s.errOut.String())
	}

	rewriteAuthority(t, auth, "tok-b", "rt-b", time.Now().Add(9*time.Minute))
	waitFor(t, "the new grant's identical edge refusal to be logged", func() bool {
		return strings.Count(s.errOut.String(), "ticker: ") == 2
	})
}

// TestTickerDoesNotRepostAfterAPossiblySpentAnswer: a 5xx after the POST may
// have consumed the single-use token. The ticker logs once and does not submit
// the same grant again; a changed authority (a login or peer rotation) clears
// the skip.
func TestTickerDoesNotRepostAfterAPossiblySpentAnswer(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	token.setStatus(http.StatusServiceUnavailable, "")

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	waitFor(t, "the ticker's 5xx refusal to be logged", func() bool {
		return strings.Contains(s.errOut.String(), "ticker: refresh refused temporarily: portal answered 503")
	})
	time.Sleep(80 * time.Millisecond) // many ticks on the same fingerprint
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs after a possibly spent answer, want 1", n)
	}
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 1 {
		t.Fatalf("ticker log lines = %d, want 1:\n%s", got, s.errOut.String())
	}
	j, ok, err := cred.ReadJournal(cred.JournalPath(state))
	if err != nil || !ok || j.Phase != cred.PhaseAnswered || j.Status != http.StatusServiceUnavailable {
		t.Fatalf("journal = %+v ok=%v err=%v, want answered/503 kept after the refusal", j, ok, err)
	}

	// A new login replaces the grant; its refresh token makes the journal
	// stale, so the ticker may try the new one.
	token.setStatus(0, "")
	rewriteAuthority(t, auth, "tok-new", "rt-new", time.Now().Add(9*time.Minute))
	waitFor(t, "the ticker to refresh the replacement grant and retire the stale journal", func() bool {
		c, err := cred.Read(auth)
		if err != nil || c.AccessToken != "tok-refreshed" {
			return false
		}
		// redeem writes the authority before it unlinks the stale journal, so
		// seeing the new token alone races the unlink.
		_, ok, jerr := cred.ReadJournal(cred.JournalPath(state))
		return jerr == nil && !ok
	})
	posts := token.seen()
	if len(posts) != 2 || posts[0].refresh != "rt-a" || posts[1].refresh != "rt-new" {
		t.Fatalf("token endpoint saw %+v, want one POST for rt-a and one for rt-new", posts)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal after the replacement grant refreshed: ok=%v err=%v, want stale journal removed", ok, err)
	}
}

// TestTickerDoesNotPostWithPossiblySpentJournalAfterRestart: the answered
// possibly-spent journal is durable, so a fresh daemon suppresses the grant
// across restarts with zero POSTs. The ticker logs the refusal once, keeps the
// journal, and a new login (StoreLogin) replaces the refresh token and lets the
// new grant refresh.
func TestTickerDoesNotPostWithPossiblySpentJournalAfterRestart(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))
	writeJournal(t, state, cred.Journal{
		Phase:              cred.PhaseAnswered,
		Epoch:              0,
		SentAt:             time.Now().Add(-time.Minute),
		AnsweredAt:         time.Now().Add(-time.Minute),
		RefreshFingerprint: cred.Fingerprint("rt-a"),
		Status:             http.StatusInternalServerError,
		Body:               `{"error":"server_error"}`,
	})

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	waitFor(t, "the ticker's possibly-spent journal refusal to be logged", func() bool {
		return strings.Contains(s.errOut.String(), "ticker: refresh refused temporarily: portal answered 500")
	})
	time.Sleep(80 * time.Millisecond) // many ticks on the same fingerprint
	if n := token.refreshPosts(); n != 0 {
		t.Fatalf("token endpoint saw %d POSTs with a possibly-spent journal, want 0 (durable across restart)", n)
	}
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 1 {
		t.Fatalf("ticker log lines = %d, want 1:\n%s", got, s.errOut.String())
	}
	if j, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || !ok || j.Status != http.StatusInternalServerError {
		t.Fatalf("journal = %+v ok=%v err=%v, want answered/500 kept", j, ok, err)
	}
	if !strings.Contains(s.errOut.String(), "serving the on-disk token") {
		t.Fatalf("boot did not log serving the on-disk token:\n%s", s.errOut.String())
	}

	// A new login mints a new refresh token and witness; the old journal is
	// stale and the ticker refreshes the new grant.
	if _, err := cred.StoreLogin(auth, state, cred.Credential{
		AccessToken:  "tok-login",
		RefreshToken: "rt-login",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    time.Now().Add(9 * time.Minute),
	}, 0, time.Now()); err != nil {
		t.Fatalf("StoreLogin: %v", err)
	}
	waitFor(t, "the ticker to refresh the login's grant and retire the stale journal", func() bool {
		c, err := cred.Read(auth)
		if err != nil || c.AccessToken != "tok-refreshed" {
			return false
		}
		// redeem writes the authority before it unlinks the stale journal.
		_, ok, jerr := cred.ReadJournal(cred.JournalPath(state))
		return jerr == nil && !ok
	})
	posts := token.seen()
	if len(posts) != 1 || posts[0].refresh != "rt-login" {
		t.Fatalf("token endpoint saw %+v, want one POST for the login's rt-login", posts)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal after the login refreshed: ok=%v err=%v, want stale journal removed", ok, err)
	}
}

// TestTickerDoesNotRepostATerminalRefusal: a terminal refusal will not heal by
// retrying. The ticker logs once, stops POSTing that refresh-token fingerprint,
// and resumes when a new login replaces the authority.
func TestTickerDoesNotRepostATerminalRefusal(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	token.setStatus(http.StatusBadRequest, `{"error":"invalid_grant"}`)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	waitFor(t, "the ticker's terminal refusal to be logged", func() bool {
		return strings.Contains(s.errOut.String(), "ticker: refresh rejected: sign-in required")
	})
	time.Sleep(80 * time.Millisecond) // many ticks on the same fingerprint
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs for a terminally refused grant, want 1", n)
	}
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 1 {
		t.Fatalf("ticker log lines = %d, want 1:\n%s", got, s.errOut.String())
	}

	// An authority that cannot be read is not a new grant: the suppression
	// stays until a successful read shows a different refresh token.
	away := auth + ".away"
	if err := os.Rename(auth, away); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond) // ticks with an unreadable authority
	if err := os.Rename(away, auth); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if n := token.refreshPosts(); n != 1 {
		t.Fatalf("token endpoint saw %d POSTs after the authority was unreadable and came back, want 1", n)
	}
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 1 {
		t.Fatalf("ticker log lines = %d after read errors, want 1:\n%s", got, s.errOut.String())
	}

	// A new login replaces the authority with a grant the portal also refuses:
	// the new refusal is a new streak and must be logged, not swallowed by the
	// old grant's dedup key.
	rewriteAuthority(t, auth, "tok-new", "rt-new", time.Now().Add(9*time.Minute))
	waitFor(t, "the new grant's terminal refusal to be logged", func() bool {
		return strings.Count(s.errOut.String(), "ticker: ") == 2
	})
	if n := token.refreshPosts(); n != 2 {
		t.Fatalf("token endpoint saw %d POSTs for two refused grants, want 2", n)
	}

	// A healthy portal plus another login lets the ticker refresh the new grant.
	token.setStatus(0, "")
	rewriteAuthority(t, auth, "tok-third", "rt-third", time.Now().Add(9*time.Minute))
	waitFor(t, "the ticker to refresh the replacement grant", func() bool {
		c, err := cred.Read(auth)
		return err == nil && c.AccessToken == "tok-refreshed"
	})
	posts := token.seen()
	if len(posts) != 3 || posts[0].refresh != "rt-a" || posts[1].refresh != "rt-new" || posts[2].refresh != "rt-third" {
		t.Fatalf("token endpoint saw %+v, want POSTs for rt-a, rt-new, rt-third", posts)
	}
}

// TestTickerBindsARefusalToTheGrantThePortalJudged: a login can replace the
// authority while the refused POST is still returning. The suppression must be
// keyed to the grant cred judged under auth.lock (rt-a), not to the replacement
// rt-b that happened to be on disk after the lock was released.
func TestTickerBindsARefusalToTheGrantThePortalJudged(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	token.setStatus(http.StatusBadRequest, `{"error":"invalid_grant"}`)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	var swapOnce sync.Once
	var swapErr error
	var swapErrMu sync.Mutex
	token.onToken = func() {
		swapOnce.Do(func() {
			doc := fmt.Sprintf(
				`{"providers":{"nous":{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","scope":"inference:invoke","expires_at":%q}}}`,
				"tok-b", "rt-b", time.Now().Add(9*time.Minute).UTC().Format(time.RFC3339))
			tmp := auth + ".swap"
			err := os.WriteFile(tmp, []byte(doc), 0o600)
			if err == nil {
				err = os.Rename(tmp, auth)
			}
			swapErrMu.Lock()
			swapErr = err
			swapErrMu.Unlock()
			token.setStatus(0, "")
		})
	}

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
	})
	defer s.stop(t)

	// The first tick tries rt-a and is refused; the replacement rt-b was never
	// refused, so the next tick must refresh it.
	waitFor(t, "the ticker to refresh the replacement grant", func() bool {
		c, err := cred.Read(auth)
		return err == nil && c.AccessToken == "tok-refreshed"
	})
	swapErrMu.Lock()
	err := swapErr
	swapErrMu.Unlock()
	if err != nil {
		t.Fatalf("swap authority in hook: %v", err)
	}
	posts := token.seen()
	if len(posts) != 2 || posts[0].refresh != "rt-a" || posts[1].refresh != "rt-b" {
		t.Fatalf("token endpoint saw %+v, want one refused POST for rt-a and one refresh for rt-b", posts)
	}
}

// TestTickerStopsWithTheServer: an idle ticker with a long period must not make
// shutdown wait for the timer; the stop context ends the loop promptly.
func TestTickerStopsWithTheServer(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(30*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		// An hour between ticks: shutdown must select on the stop context, not
		// wait for the timer to fire.
		refreshEvery: time.Hour,
		stopGrace:    50 * time.Millisecond,
	})
	waitFor(t, "the ticker goroutine to start", tickerOnStack)
	start := time.Now()
	s.cancel()
	select {
	case code := <-s.done:
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0:\n%s", code, s.errOut.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop promptly with an hour-long ticker period")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("shutdown took %s, want prompt cancellation of the ticker", elapsed)
	}
	// serve does not join the ticker goroutine; it must have exited on its own
	// context. A ticker that ignored cancellation would still sit in its select.
	waitFor(t, "the ticker goroutine to exit", func() bool { return !tickerOnStack() })
	if token.refreshPosts() != 0 || len(upstream.seen()) != 0 {
		t.Fatalf("shutdown made requests: token POSTs=%d upstream=%d", token.refreshPosts(), len(upstream.seen()))
	}
}

// TestTickerRefreshRefusesAnAlreadyCanceledContext: a tick that wakes after
// stop was requested must not enter the refresh gate or start a POST.
func TestTickerRefreshRefusesAnAlreadyCanceledContext(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))
	source := &diskCredential{
		authPath: auth, stateDir: state, now: time.Now,
		refresher: &cred.Refresher{AuthPath: auth, StateDir: state, PortalURL: "http://127.0.0.1:1"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := source.tickerRefresh(ctx); !errors.Is(err, errTickerClosed) {
		t.Fatalf("tickerRefresh = %v, want errTickerClosed for a canceled context", err)
	}
	source.refreshes.mu.Lock()
	n := source.refreshes.n
	source.refreshes.mu.Unlock()
	if n != 0 {
		t.Fatalf("the canceled tick was counted as a refresh: n = %d", n)
	}
}

// tickerOnStack reports whether a ticker goroutine is currently on the stack.
// It is how the shutdown test observes the goroutine that serve itself does not
// join.
func tickerOnStack() bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return bytes.Contains(buf[:n], []byte("(*diskCredential).ticker"))
}

// TestTickerRefreshIsWaitedForOnStop: a ticker POST is detached from the stop
// context for the same reason a 401's is. Stop must wait for its answer to be
// recorded instead of exiting between the POST and the journal, whether the
// refresh came from a client 401 or from the timer.
func TestTickerRefreshIsWaitedForOnStop(t *testing.T) {
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()
	token, tokenURL := newTokenEndpoint(t)
	entered := make(chan struct{})
	hold := make(chan struct{})
	token.entered = entered
	token.hold = hold
	var release sync.Once
	unblock := func() { release.Do(func() { close(hold) }) }
	defer unblock()

	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state,
		refreshEvery: 5 * time.Millisecond,
		stopGrace:    50 * time.Millisecond,
	})
	joined := false
	t.Cleanup(func() {
		s.cancel()
		if joined {
			return
		}
		select {
		case <-s.done:
		case <-time.After(10 * time.Second):
			t.Errorf("serve did not stop during cleanup:\n%s", s.errOut.String())
		}
	})

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the ticker's refresh POST never reached the token endpoint")
	}
	s.cancel()
	select {
	case code := <-s.done:
		joined = true
		t.Fatalf("serve exited %d while the ticker's refresh was still in flight:\n%s", code, s.errOut.String())
	case <-time.After(250 * time.Millisecond):
	}

	unblock()
	select {
	case code := <-s.done:
		joined = true
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0:\n%s", code, s.errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop after the ticker's refresh was answered")
	}
	stored, err := cred.Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if stored.AccessToken != "tok-refreshed" {
		t.Fatalf("the authority carries %q; the ticker's answer was not recorded before exit", stored.AccessToken)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal ok=%v err=%v, want the answer applied and unlinked", ok, err)
	}
}

// TestServeDrillPointsUpstreamAndPortalAtTheStub drives the real serve flag
// path against one loopback stub that answers both the token endpoint and the
// inference routes. The authority carries a stale access token so the first
// forwarded request is refused 401, one refresh lands on the stub's token
// endpoint, and the retry carries the rotated token back to the same stub.
// Destinations are asserted before the daemon starts, so a wiring regression
// fails without a packet reaching a compiled-in host.
func TestServeDrillPointsUpstreamAndPortalAtTheStub(t *testing.T) {
	portal := drill.New()
	defer portal.Close()
	access, refresh := portal.Tokens()
	home, state := drillHome(t, access, refresh)

	// The unspecified loopback spelling is the one Go's ProxyFromEnvironment
	// does not exempt, so a dead proxy proves the drill clients ignore it.
	stubURL := strings.Replace(portal.URL(), "127.0.0.1", "0.0.0.0", 1)
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	// Premise: the dead proxy must block a stock client from the 0.0.0.0 stub,
	// or the drill-client assertions below could not tell them apart.
	stock := &http.Client{Timeout: 500 * time.Millisecond}
	if resp, err := stock.Get(stubURL + "/drill/state"); err == nil {
		resp.Body.Close()
		t.Fatal("stock client reached the stub despite HTTP_PROXY; the dead-proxy test premise is invalid")
	}

	opt, err := serveWiring(home, "127.0.0.1:0", stubURL, true)
	if err != nil {
		t.Fatal(err)
	}
	if !opt.drill {
		t.Fatal("serve drill wiring did not select the drill clients")
	}
	if got := opt.upstream.String(); got != stubURL {
		t.Fatalf("upstream = %q, want the stub %q (compiled-in default is %q)", got, stubURL, defaultInferenceURL)
	}
	if got := opt.portal.String(); got != stubURL {
		t.Fatalf("portal = %q, want the stub %q (compiled-in default is %q)", got, stubURL, defaultPortalURL)
	}
	if opt.authPath != authPath(home) || opt.stateDir != state {
		t.Fatalf("drill paths = (%q, %q), want the sandbox (%q, %q)", opt.authPath, opt.stateDir, authPath(home), state)
	}

	// Stale bearer while the stub still holds the seed: 401 -> refresh -> retry.
	rewriteAuthority(t, authPath(home), "stale-access", refresh, time.Now().Add(time.Hour))

	ctx, cancel := context.WithCancel(context.Background())
	out, errOut := &syncBuffer{}, &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- runServeContext(ctx, []string{"--addr", "127.0.0.1:0", "--drill", "--portal-url", stubURL}, out, errOut)
	}()
	joined := false
	t.Cleanup(func() {
		cancel()
		if joined {
			return
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Errorf("serve did not stop during cleanup:\n%s", errOut.String())
		}
	})

	var servedAddr string
	deadline := time.Now().Add(10 * time.Second)
	for servedAddr == "" {
		select {
		case code := <-done:
			joined = true
			t.Fatalf("serve exited %d before it was ready:\n%s", code, errOut.String())
		default:
		}
		if line := out.String(); strings.Contains(line, "keryx: serving http://") {
			rest := line[strings.Index(line, "keryx: serving http://")+len("keryx: serving http://"):]
			if i := strings.IndexAny(rest, " \n"); i > 0 {
				servedAddr = rest[:i]
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve never printed its serving line:\n%s\n%s", out.String(), errOut.String())
		}
		time.Sleep(5 * time.Millisecond)
	}

	resp := do(t, servedAddr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 from the stub: %s", resp.StatusCode, readAll(t, resp.Body))
	}
	if body := readAll(t, resp.Body); !strings.Contains(body, "drill-model") {
		t.Fatalf("body = %q, want the stub's inference answer", body)
	}

	st := portal.State()
	if st.Posts != 1 {
		t.Fatalf("token POSTs at the stub = %d, want 1 refresh", st.Posts)
	}
	if st.Upstream != 2 {
		t.Fatalf("upstream requests at the stub = %d, want the refused bearer and the retry", st.Upstream)
	}
	if st.Revoked {
		t.Fatal("the stub chain was revoked")
	}
	newAccess, newRefresh := portal.Tokens()
	if newAccess == access || newRefresh == refresh {
		t.Fatalf("the stub did not rotate: access %q, refresh %q", newAccess, newRefresh)
	}
	if st.RefreshFingerprint != cred.Fingerprint(newRefresh) {
		t.Fatalf("state refresh_fp = %q, want the stub's rotated token", st.RefreshFingerprint)
	}
	stored, err := cred.Read(authPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if stored.AccessToken != newAccess || stored.RefreshToken != newRefresh {
		t.Fatalf("authority = (%q, %q), want the stub's rotated pair (%q, %q)", stored.AccessToken, stored.RefreshToken, newAccess, newRefresh)
	}
	if stored.Epoch != 1 {
		t.Fatalf("authority epoch = %d, want 1", stored.Epoch)
	}
	if _, ok, err := cred.ReadJournal(cred.JournalPath(state)); err != nil || ok {
		t.Fatalf("journal ok=%v err=%v, want the refresh applied and unlinked", ok, err)
	}

	cancel()
	select {
	case code := <-done:
		joined = true
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0:\n%s", code, errOut.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
	if log := out.String(); strings.Contains(log, defaultInferenceURL) || strings.Contains(log, defaultPortalURL) {
		t.Fatalf("serve output names a compiled-in host: %q", log)
	}
}

// TestServeRefusesAPortalURLWithoutDrill: --portal-url outside --drill is how a
// refresh token could be sent to a host nobody vetted, so it is misuse even
// when the URL is the default, https, or loopback. The refusal must come before
// the state directory, owner claim, authority lock, or listener exist. The
// configured port is held, so a regression that got as far as binding would
// exit 3 instead of hanging the test.
func TestServeRefusesAPortalURLWithoutDrill(t *testing.T) {
	for _, raw := range []string{
		"https://portal.nousresearch.com",
		"https://portal.example",
		"http://portal.example",
		"http://127.0.0.1:8687",
		"https://localhost:8687",
		"ftp://127.0.0.1:8687",
	} {
		t.Run(raw, func(t *testing.T) {
			home := isolateHome(t)
			auth := filepath.Join(home, ".hermes", "auth.json")
			writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			var out, errOut bytes.Buffer
			code := runServe([]string{"--addr", ln.Addr().String(), "--portal-url", raw}, &out, &errOut)
			if code != 4 {
				t.Fatalf("exit = %d, want 4:\n%s", code, errOut.String())
			}
			if !strings.Contains(errOut.String(), "--drill") {
				t.Fatalf("output = %q, want --drill named as the requirement", errOut.String())
			}
			if strings.Contains(out.String(), "serving") {
				t.Fatalf("output = %q, want no serving line", out.String())
			}
			state := filepath.Join(home, ".local", "state", "keryx")
			if _, err := os.Stat(state); !os.IsNotExist(err) {
				t.Fatalf("refusal created or claimed state directory %s: %v", state, err)
			}
			if _, err := os.Stat(filepath.Join(home, ".hermes", "auth.lock")); !os.IsNotExist(err) {
				t.Fatalf("refusal opened the authority lock: %v", err)
			}
		})
	}
}

// TestServeDrillRefusals: under --drill the portal is required and must be a
// loopback http or https base. Every case holds a port and a valid sandbox, so
// a regression that served instead of refusing would exit 3 (or claim state)
// rather than hang or reach the network.
func TestServeDrillRefusals(t *testing.T) {
	cases := []struct {
		name   string
		portal string
		want   string
	}{
		{"missing portal", "", "--portal-url"},
		{"real portal", "https://portal.nousresearch.com", "loopback"},
		{"public http", "http://portal.example", "loopback"},
		{"private address", "http://10.0.0.5:8687", "loopback"},
		{"ftp", "ftp://127.0.0.1:8687", "http or https"},
		{"userinfo", "http://user:pass@127.0.0.1:8687", "user info"},
		{"query", "http://127.0.0.1:8687?x=1", "query"},
		{"fragment", "http://127.0.0.1:8687#x", "fragment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, state := drillHome(t, "seed-access", "seed-refresh")
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			args := []string{"--addr", ln.Addr().String(), "--drill"}
			if tc.portal != "" {
				args = append(args, "--portal-url", tc.portal)
			}
			var out, errOut bytes.Buffer
			code := runServe(args, &out, &errOut)
			if code != 4 {
				t.Fatalf("exit = %d, want 4:\n%s", code, errOut.String())
			}
			if !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("output = %q, want %q", errOut.String(), tc.want)
			}
			if strings.Contains(out.String(), "serving") {
				t.Fatalf("output = %q, want no serving line", out.String())
			}
			if _, err := os.Stat(filepath.Join(state, "owner.lock")); !os.IsNotExist(err) {
				t.Fatalf("a refused drill claimed the state directory: %v", err)
			}
		})
	}
}

// TestServeDrillRefusesUnsafeSandbox: --drill uses the same throwaway check as
// login and the drill commands. Without it a caller with KERYX_STATE_DIR in a
// sandbox and HOME pointing at the real authority would serve and rotate the
// live credential.
func TestServeDrillRefusesUnsafeSandbox(t *testing.T) {
	occupied := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln.Addr().String()
	}
	run := func(t *testing.T, addr string) (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := runServe([]string{"--addr", addr, "--drill", "--portal-url", "http://127.0.0.1:8687"}, &out, &errOut)
		if strings.Contains(out.String(), "serving") {
			t.Fatalf("a refused drill printed a serving line: %q", out.String())
		}
		return code, errOut.String()
	}

	t.Run("no state directory", func(t *testing.T) {
		home := isolateHome(t)
		writeAuthority(t, filepath.Join(home, ".hermes", "auth.json"), "tok-a", "rt-a", time.Now().Add(time.Hour))
		code, errOut := run(t, occupied(t))
		if code != 4 {
			t.Fatalf("exit = %d, want 4: %s", code, errOut)
		}
		if !strings.Contains(errOut, "KERYX_STATE_DIR") {
			t.Fatalf("output = %q, want KERYX_STATE_DIR named", errOut)
		}
		if _, err := os.Stat(filepath.Join(home, ".local", "state", "keryx")); !os.IsNotExist(err) {
			t.Fatalf("refusal created state: %v", err)
		}
	})

	t.Run("HOME outside the drill root", func(t *testing.T) {
		root := t.TempDir()
		state := filepath.Join(root, "state")
		home := t.TempDir()
		writeAuthority(t, filepath.Join(home, ".hermes", "auth.json"), "tok-a", "rt-a", time.Now().Add(time.Hour))
		t.Setenv("HOME", home)
		t.Setenv("KERYX_STATE_DIR", state)
		t.Setenv("XDG_STATE_HOME", "")
		code, errOut := run(t, occupied(t))
		if code != 4 {
			t.Fatalf("exit = %d, want 4: %s", code, errOut)
		}
		if !strings.Contains(errOut, "HOME") {
			t.Fatalf("output = %q, want HOME named", errOut)
		}
		if _, err := os.Stat(state); !os.IsNotExist(err) {
			t.Fatalf("refusal created state dir %s: %v", state, err)
		}
	})

	t.Run("journal for another chain", func(t *testing.T) {
		_, state := drillHome(t, "chain-a-access", "chain-a-refresh")
		writeSent(t, state, "chain-b-refresh")
		code, errOut := run(t, occupied(t))
		if code != 4 {
			t.Fatalf("exit = %d, want 4: %s", code, errOut)
		}
		if !strings.Contains(errOut, "different drills") {
			t.Fatalf("output = %q, want the chain mismatch named", errOut)
		}
		if _, err := os.Stat(cred.JournalPath(state)); err != nil {
			t.Fatalf("refusal removed the other chain's journal: %v", err)
		}
	})

	t.Run("non-loopback addr creates nothing", func(t *testing.T) {
		root := t.TempDir()
		state := filepath.Join(root, "state")
		home := filepath.Join(root, "home")
		writeAuthority(t, filepath.Join(home, ".hermes", "auth.json"), "tok-a", "rt-a", time.Now().Add(time.Hour))
		t.Setenv("HOME", home)
		t.Setenv("KERYX_STATE_DIR", state)
		t.Setenv("XDG_STATE_HOME", "")
		code, errOut := run(t, "0.0.0.0:0")
		if code != 4 {
			t.Fatalf("exit = %d, want 4: %s", code, errOut)
		}
		if !strings.Contains(errOut, "--addr") {
			t.Fatalf("output = %q, want --addr named", errOut)
		}
		if _, err := os.Stat(state); !os.IsNotExist(err) {
			t.Fatalf("addr refusal created state dir %s: %v", state, err)
		}
	})
}

func TestRunServeRejectsAnUnknownFlagAndAStrayArgument(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"unknown flag", []string{"--bogus"}, "flag provided but not defined"},
		{"stray argument", []string{"now"}, "unexpected argument"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var errOut bytes.Buffer
			if code := runServe(tc.args, io.Discard, &errOut); code != 4 {
				t.Fatalf("exit = %d, want 4", code)
			}
			if !bytes.Contains(errOut.Bytes(), []byte(tc.want)) {
				t.Fatalf("output = %q, want %q", errOut.String(), tc.want)
			}
		})
	}
}
