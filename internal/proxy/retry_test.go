package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// exchange is one request the portal saw, with the two headers that decide a
// 401 retry: the credential it carried, and whether the caller's own headers
// survived the second build.
type exchange struct {
	method string
	auth   string
	body   []byte
	header http.Header
}

// scriptedPortal answers by request number. A test says what the first, second,
// and later requests get; every request is recorded.
type scriptedPortal struct {
	server *httptest.Server
	mu     sync.Mutex
	got    []exchange
	reply  func(n int) (status int, body string)
}

func newScriptedPortal(t *testing.T, reply func(n int) (status int, body string)) *scriptedPortal {
	t.Helper()
	p := &scriptedPortal{reply: reply}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("portal read: %v", err)
		}
		p.mu.Lock()
		n := len(p.got) + 1
		p.got = append(p.got, exchange{
			method: r.Method,
			auth:   r.Header.Get("Authorization"),
			body:   body,
			header: r.Header.Clone(),
		})
		p.mu.Unlock()

		status, text := p.reply(n)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, text)
	}))
	t.Cleanup(p.server.Close)
	return p
}

func (p *scriptedPortal) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.got)
}

func (p *scriptedPortal) at(t *testing.T, i int) exchange {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= len(p.got) {
		t.Fatalf("the portal saw %d requests, wanted request %d", len(p.got), i+1)
	}
	return p.got[i]
}

// rotatingStub is a credential that can hand back a newer token. calls counts
// how often the proxy asked; next models the token a peer already wrote, or a
// refresh this test made up. failed records the handle the proxy passed so a
// test can prove the chain traveled from AccessToken to Refresh.
type rotatingStub struct {
	token     string
	chain     string
	next      string
	nextChain string
	err       error
	calls     int
	failed    []Token
}

func (r *rotatingStub) AccessToken(context.Context) (Token, error) {
	return Token{Value: r.token, Chain: r.chain}, nil
}

func (r *rotatingStub) Refresh(_ context.Context, failed Token) (Token, error) {
	r.calls++
	r.failed = append(r.failed, failed)
	if r.err != nil {
		return Token{}, r.err
	}
	return Token{Value: r.next, Chain: r.nextChain}, nil
}

func newScriptedServer(t *testing.T, p *scriptedPortal, tokens AccessTokens, rotator TokenRotator) *Server {
	t.Helper()
	base, err := url.Parse(p.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokens, Rotator: rotator})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Test401RotatedPeerRetriesWithoutRefresh: the credential already carries a
// newer token (a peer rotated it), so the retry goes out with that token and
// the portal's first answer never reaches the client. The proxy asks the
// credential exactly once either way.
func Test401RotatedPeerRetriesWithoutRefresh(t *testing.T) {
	p := newScriptedPortal(t, func(n int) (int, string) {
		if n == 1 {
			return http.StatusUnauthorized, `{"error":"token revoked"}`
		}
		return http.StatusOK, `{"ok":true}`
	})
	tokens := &rotatingStub{token: "tok-old", next: "tok-new"}
	s := newScriptedServer(t, p, tokens, tokens)

	w := do(s, request{
		method: "POST", target: "/v1/chat/completions",
		header: map[string]string{"X-Keep": "yes", "Authorization": "Bearer client-secret"},
		body:   `{"model":"x"}`,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if got := w.Body.String(); got != `{"ok":true}` {
		t.Fatalf("body = %q, want the retried answer", got)
	}
	if p.count() != 2 {
		t.Fatalf("the portal saw %d requests, want 2", p.count())
	}
	if got := p.at(t, 0).auth; got != "Bearer tok-old" {
		t.Fatalf("first authorization = %q", got)
	}
	second := p.at(t, 1)
	if second.auth != "Bearer tok-new" {
		t.Fatalf("second authorization = %q, want the rotated token", second.auth)
	}
	if second.method != "POST" || string(second.body) != `{"model":"x"}` {
		t.Fatalf("the retry changed the request: %s %q", second.method, second.body)
	}
	if got := second.header.Get("X-Keep"); got != "yes" {
		t.Fatalf("the retry dropped the caller's header: X-Keep = %q", got)
	}
	if got := second.header.Get("Authorization"); strings.Contains(got, "client-secret") {
		t.Fatalf("the retry carried the client's credential: %q", got)
	}
	if tokens.calls != 1 {
		t.Fatalf("the credential was asked %d times, want 1", tokens.calls)
	}
}

// Test401RetriesOnce: a retried request that is refused again goes to the
// client as-is. A second refresh would redeem a token the portal just refused,
// and a third send could run a completion twice.
func Test401RetriesOnce(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) {
		return http.StatusUnauthorized, `{"error":"still revoked"}`
	})
	tokens := &rotatingStub{token: "tok-old", next: "tok-new"}
	s := newScriptedServer(t, p, tokens, tokens)

	w := do(s, request{method: "POST", target: "/v1/chat/completions", body: `{"model":"x"}`})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if got := w.Body.String(); got != `{"error":"still revoked"}` {
		t.Fatalf("body = %q, want the portal's answer", got)
	}
	if p.count() != 2 {
		t.Fatalf("the portal saw %d requests, want exactly 2", p.count())
	}
	if tokens.calls != 1 {
		t.Fatalf("the credential was asked %d times, want 1", tokens.calls)
	}
}

func Test401WithoutARotatorIsForwarded(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) {
		return http.StatusUnauthorized, `{"error":"sign in"}`
	})
	tokens := tokenStub{token: "tok"}
	s := newScriptedServer(t, p, tokens, nil) // a read-only source: no Rotator

	w := do(s, request{method: "GET", target: "/v1/models"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if got := w.Body.String(); got != `{"error":"sign in"}` {
		t.Fatalf("body = %q", got)
	}
	if p.count() != 1 {
		t.Fatalf("the portal saw %d requests, want 1", p.count())
	}
}

func Test401RefreshFailureKeepsThePortalAnswer(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) {
		return http.StatusUnauthorized, `{"error":"sign in again"}`
	})
	tokens := &rotatingStub{token: "tok-old", err: errors.New("refresh rejected: sign-in required")}
	s := newScriptedServer(t, p, tokens, tokens)

	w := do(s, request{method: "GET", target: "/v1/models"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the portal's 401", w.Code)
	}
	if got := w.Body.String(); got != `{"error":"sign in again"}` {
		t.Fatalf("body = %q, want the portal's explanation", got)
	}
	if p.count() != 1 {
		t.Fatalf("the portal saw %d requests, want 1", p.count())
	}
	if tokens.calls != 1 {
		t.Fatalf("the credential was asked %d times, want 1", tokens.calls)
	}
}

func Test401SameTokenDoesNotRetry(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) {
		return http.StatusUnauthorized, `{"error":"revoked"}`
	})
	tokens := &rotatingStub{token: "tok-old", next: "tok-old"}
	s := newScriptedServer(t, p, tokens, tokens)

	w := do(s, request{method: "GET", target: "/v1/models"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if p.count() != 1 {
		t.Fatalf("the portal saw %d requests; the same token cannot fix a 401", p.count())
	}
	if tokens.calls != 1 {
		t.Fatalf("the credential was asked %d times, want 1", tokens.calls)
	}
}

func TestOnly401Refreshes(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			p := newScriptedPortal(t, func(int) (int, string) { return status, `{"error":"no"}` })
			tokens := &rotatingStub{token: "tok-old", next: "tok-new"}
			s := newScriptedServer(t, p, tokens, tokens)

			w := do(s, request{method: "GET", target: "/v1/models"})
			if w.Code != status {
				t.Fatalf("status = %d, want %d", w.Code, status)
			}
			if p.count() != 1 {
				t.Fatalf("a %d was retried: %d requests", status, p.count())
			}
			if tokens.calls != 0 {
				t.Fatalf("a %d asked the credential to rotate", status)
			}
		})
	}
}

// closeRecorder is a response body that remembers being closed. The refused
// 401 body is the proxy's own client-side body, so only a direct call can see
// whether it was closed.
type closeRecorder struct {
	closed bool
}

func (c *closeRecorder) Read([]byte) (int, error) { return 0, io.EOF }
func (c *closeRecorder) Close() error             { c.closed = true; return nil }

type cancelOnRefresh struct {
	cancel context.CancelFunc
}

func (c *cancelOnRefresh) AccessToken(context.Context) (Token, error) {
	return Token{Value: "tok-old"}, nil
}
func (c *cancelOnRefresh) Refresh(context.Context, Token) (Token, error) {
	c.cancel()
	return Token{}, context.Canceled
}

func Test401BodyIsClosedWhenTheClientLeavesDuringRefresh(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &closeRecorder{}
	first := &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: body}
	r := httptest.NewRequest("GET", "http://127.0.0.1:8686/v1/models", nil).WithContext(ctx)
	s := &Server{rotator: &cancelOnRefresh{cancel: cancel}}

	if got := s.retry401(httptest.NewRecorder(), r, nil, Token{Value: "tok-old"}, first); got != nil {
		t.Fatal("a retry was attempted after the client left")
	}
	if !body.closed {
		t.Fatal("the refused 401 body was left open with the client gone")
	}
}

func Test401BodyIsClosedBeforeTheRetry(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) { return http.StatusOK, `{"ok":true}` })
	tokens := &rotatingStub{token: "tok-old", next: "tok-new"}
	s := newScriptedServer(t, p, tokens, tokens)

	body := &closeRecorder{}
	first := &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: body}
	r := httptest.NewRequest("POST", "http://127.0.0.1:8686/v1/chat/completions", strings.NewReader("x"))
	got := s.retry401(httptest.NewRecorder(), r, []byte("x"), Token{Value: "tok-old"}, first)
	if got == nil {
		t.Fatal("no retry was attempted")
	}
	got.Body.Close()
	if !body.closed {
		t.Fatal("the refused 401 body was still open when the retry was sent")
	}
}

// blockingBody is a response body that can never be read until it is closed:
// the portal sent 401 headers and then stalled. Draining it would hang.
type blockingBody struct {
	closed chan struct{}
}

func (b *blockingBody) Read([]byte) (int, error) {
	<-b.closed
	return 0, io.EOF
}

func (b *blockingBody) Close() error {
	close(b.closed)
	return nil
}

func Test401BodyIsNotDrainedBeforeARetry(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) { return http.StatusOK, `{"ok":true}` })
	tokens := &rotatingStub{token: "tok-old", next: "tok-new"}
	s := newScriptedServer(t, p, tokens, tokens)

	first := &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{},
		Body: &blockingBody{closed: make(chan struct{})}}
	r := httptest.NewRequest("POST", "http://127.0.0.1:8686/v1/chat/completions", strings.NewReader("x"))

	done := make(chan *http.Response, 1)
	go func() { done <- s.retry401(httptest.NewRecorder(), r, []byte("x"), Token{Value: "tok-old"}, first) }()
	select {
	case got := <-done:
		if got == nil {
			t.Fatal("no retry was attempted")
		}
		got.Body.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("disposal of the refused 401 body blocked the retry")
	}
}

func Test401WhitespaceTokenDoesNotRetry(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) {
		return http.StatusUnauthorized, `{"error":"revoked"}`
	})
	tokens := &rotatingStub{token: "tok-old", next: "tok-old "}
	s := newScriptedServer(t, p, tokens, tokens)

	w := do(s, request{method: "GET", target: "/v1/models"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if p.count() != 1 {
		t.Fatalf("the portal saw %d requests; a whitespace difference is the same token", p.count())
	}
}

func Test401EmptyRefreshTokenDoesNotRetry(t *testing.T) {
	p := newScriptedPortal(t, func(int) (int, string) {
		return http.StatusUnauthorized, `{"error":"revoked"}`
	})
	tokens := &rotatingStub{token: "tok-old", next: ""}
	s := newScriptedServer(t, p, tokens, tokens)

	w := do(s, request{method: "GET", target: "/v1/models"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if p.count() != 1 {
		t.Fatalf("the portal saw %d requests; an empty token cannot fix a 401", p.count())
	}
}

// Test401RetryThatCannotReachThePortalIs502: the first 401 body is already
// gone, so the retry's transport failure is the only answer left. It must not
// become a second refresh.
func Test401RetryThatCannotReachThePortalIs502(t *testing.T) {
	var calls int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"revoked"}`)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		conn.Close()
	}))
	defer up.Close()

	base, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	tokens := &rotatingStub{token: "tok-old", next: "tok-new"}
	s, err := New(Config{Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokens, Rotator: tokens})
	if err != nil {
		t.Fatal(err)
	}
	w := do(s, request{method: "POST", target: "/v1/chat/completions", body: `{"model":"x"}`})
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502: %s", w.Code, w.Body.String())
	}
	if tokens.calls != 1 {
		t.Fatalf("the credential was asked %d times, want 1", tokens.calls)
	}
}

// Test401RetryLeavesTheBodyOutOfTheLog: the token never appears in a log line,
// and neither does the request body the retry re-sent.
func Test401RetryLeavesTheBodyOutOfTheLog(t *testing.T) {
	p := newScriptedPortal(t, func(n int) (int, string) {
		if n == 1 {
			return http.StatusUnauthorized, `{}`
		}
		return http.StatusOK, `{"ok":true}`
	})
	tokens := &rotatingStub{token: "tok-old", next: "tok-new"}
	base, err := url.Parse(p.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	s, err := New(Config{
		Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokens, Rotator: tokens,
		Logger: log.New(&logged, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	w := do(s, request{method: "POST", target: "/v1/chat/completions", body: `{"secret":"prompt"}`})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	for _, secret := range []string{"tok-old", "tok-new", "prompt"} {
		if strings.Contains(logged.String(), secret) {
			t.Fatalf("the log contains %q: %s", secret, logged.String())
		}
	}
}

// Test401PassesTheFailedHandleToTheRotator: the opaque chain identity read by
// AccessToken must arrive at Refresh with the failed token unchanged; the proxy
// does not infer it from disk or drop it between the two interfaces.
func Test401PassesTheFailedHandleToTheRotator(t *testing.T) {
	p := newScriptedPortal(t, func(n int) (int, string) {
		if n == 1 {
			return http.StatusUnauthorized, `{"error":"token revoked"}`
		}
		return http.StatusOK, `{"ok":true}`
	})
	tokens := &rotatingStub{token: "tok-old", chain: "chain-a", next: "tok-new", nextChain: "chain-a"}
	s := newScriptedServer(t, p, tokens, tokens)

	w := do(s, request{method: "GET", target: "/v1/models"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if tokens.calls != 1 || len(tokens.failed) != 1 {
		t.Fatalf("refresh calls = %d, failed handles = %d, want 1 each", tokens.calls, len(tokens.failed))
	}
	if got := tokens.failed[0]; got.Value != "tok-old" || got.Chain != "chain-a" {
		t.Fatalf("failed handle = %+v, want tok-old on chain-a", got)
	}
	if p.count() != 2 {
		t.Fatalf("the portal saw %d requests, want 2", p.count())
	}
}

// Test401DifferentChainDoesNotRetry: even if a rotator returns a different
// token, the proxy will not replay the old request under another login chain.
// The original 401 reaches the client unchanged and no second request is sent.
func Test401DifferentChainDoesNotRetry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chain string
	}{
		{"another chain", "chain-b"},
		{"missing chain fails closed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newScriptedPortal(t, func(int) (int, string) {
				return http.StatusUnauthorized, `{"error":"revoked"}`
			})
			tokens := &rotatingStub{
				token: "tok-old", chain: "chain-a",
				next: "tok-new", nextChain: tc.chain,
			}
			s := newScriptedServer(t, p, tokens, tokens)

			w := do(s, request{method: "POST", target: "/v1/chat/completions", body: `{"model":"x"}`})
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want the portal's 401", w.Code)
			}
			if got := w.Body.String(); got != `{"error":"revoked"}` {
				t.Fatalf("body = %q, want the original 401", got)
			}
			if p.count() != 1 {
				t.Fatalf("the portal saw %d requests, want 1: the old request was replayed under another chain", p.count())
			}
			if tokens.calls != 1 {
				t.Fatalf("the credential was asked %d times, want 1", tokens.calls)
			}
		})
	}
}
