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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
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
	mu      sync.Mutex
	hits    []hit
	status  int
	refresh string
	// entered, when non-nil, is closed when a request arrives; hold, when
	// non-nil, blocks the answer until it is closed. Together they let a test
	// cancel serve while a request is certainly unanswered, instead of racing a
	// fixed sleep.
	entered chan struct{}
	hold    chan struct{}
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
	status, answer := p.status, p.refresh
	entered, hold := p.entered, p.hold
	p.entered = nil // close once, on the first held request
	p.mu.Unlock()

	if entered != nil {
		close(entered)
	}
	if hold != nil {
		<-hold
	}
	if r.URL.Path == "/api/oauth/token" {
		w.Header().Set("Content-Type", "application/json")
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

// writeAuthority writes the smallest valid authority. expires_at is RFC 3339,
// which is what cred.Parse requires.
func writeAuthority(t *testing.T, path, access, refresh string, expires time.Time) {
	t.Helper()
	doc := fmt.Sprintf(
		`{"providers":{"nous":{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","scope":"inference:invoke","expires_at":%q}}}`,
		access, refresh, expires.UTC().Format(time.RFC3339))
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
		`{"providers":{"nous":{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","scope":"inference:invoke","expires_at":%q,"credential_epoch":%d}}}`,
		access, refresh, expires.UTC().Format(time.RFC3339), epoch)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// rewriteAuthority replaces the file atomically, the way a peer's store does,
// so a serving read sees one document or the other and never half of each.
func rewriteAuthority(t *testing.T, path, access, refresh string, expires time.Time) {
	t.Helper()
	tmp := path + ".tmp"
	writeAuthority(t, tmp, access, refresh, expires)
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
	if token != "tok-a" {
		t.Fatalf("token = %q, want the disk token", token)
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
	if token != "tok-a" {
		t.Fatalf("token = %q, want the disk token", token)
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

	token, err := source.Refresh(ctx, "tok-a")
	if err != nil {
		t.Fatalf("a client disconnect cancelled the refresh: %v", err)
	}
	if token != "tok-refreshed" {
		t.Fatalf("token = %q, want the refreshed one", token)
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

// TestRefreshesDrainWaitsForTheLastLeaver pins the counter the shutdown wait is
// built on and the gate it closes: a drain begun while work is running must not
// return until the last leaver, and an enter after drain is refused so a handler
// unwinding from the connection drain cannot start a refresh nobody waits for.
func TestRefreshesDrainWaitsForTheLastLeaver(t *testing.T) {
	var b refreshes
	if !b.enter() {
		t.Fatal("enter refused before drain")
	}
	drained := make(chan bool, 1)
	go func() { drained <- b.drain(2 * time.Second) }()
	waitFor(t, "the drain to close the gate", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.closing
	})

	select {
	case <-drained:
		t.Fatal("drain returned while a refresh was still running")
	case <-time.After(50 * time.Millisecond):
	}
	if b.enter() {
		t.Fatal("enter succeeded after drain closed the gate")
	}
	b.leave()
	select {
	case ok := <-drained:
		if !ok {
			t.Fatal("drain reported a timeout after the refresh left")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not return after the refresh left")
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

// TestRefreshesDrainReportsATimeout: the stop is bounded. A POST that outlives
// the limit makes drain report false so the caller can log it; the gate stays
// closed either way.
func TestRefreshesDrainReportsATimeout(t *testing.T) {
	var b refreshes
	if !b.enter() {
		t.Fatal("enter refused before drain")
	}
	if b.drain(20 * time.Millisecond) {
		t.Fatal("drain reported idle while a refresh was running")
	}
	if b.enter() {
		t.Fatal("enter succeeded after a timed-out drain")
	}
	b.leave()
	if !b.drain(time.Second) {
		t.Fatal("drain did not report idle after the refresh left")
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
	opt, err := serveWiring("/home/example", "127.0.0.1:8686")
	if err != nil {
		t.Fatal(err)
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
	// the portal answer 503: the retryable failure is logged once and retried.
	close(release)
	if err := <-peerDone; err != nil {
		t.Fatalf("peer lock: %v", err)
	}
	token.setStatus(http.StatusServiceUnavailable, "")
	rewriteAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(9*time.Minute))

	waitFor(t, "the ticker's retryable refusal to be logged", func() bool {
		return strings.Contains(s.errOut.String(), "ticker: refresh refused temporarily: portal answered 503")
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
	token.setStatus(0, "")
	waitFor(t, "the ticker to store the recovered portal answer", func() bool {
		c, err := cred.Read(auth)
		return err == nil && c.AccessToken == "tok-refreshed"
	})
	if got := strings.Count(s.errOut.String(), "ticker: "); got != 2 {
		t.Fatalf("ticker log lines grew after recovery: %d:\n%s", got, s.errOut.String())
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

	// A new login replaces the authority; the ticker may try the new grant.
	token.setStatus(0, "")
	rewriteAuthority(t, auth, "tok-new", "rt-new", time.Now().Add(9*time.Minute))
	waitFor(t, "the ticker to refresh the replacement grant", func() bool {
		c, err := cred.Read(auth)
		return err == nil && c.AccessToken == "tok-refreshed"
	})
	posts := token.seen()
	if len(posts) != 2 || posts[0].refresh != "rt-a" || posts[1].refresh != "rt-new" {
		t.Fatalf("token endpoint saw %+v, want one POST for rt-a and one for rt-new", posts)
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
	time.Sleep(20 * time.Millisecond) // let the ticker goroutine enter its select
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
	if token.refreshPosts() != 0 || len(upstream.seen()) != 0 {
		t.Fatalf("shutdown made requests: token POSTs=%d upstream=%d", token.refreshPosts(), len(upstream.seen()))
	}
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
