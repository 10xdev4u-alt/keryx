package proxy

import (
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
	"testing"
	"time"
)

// tokenStub is the token source the gate tests use. It is deliberately not the
// real reader: nothing in this file may touch ~/.hermes.
type tokenStub struct {
	token string
	err   error
}

func (t tokenStub) AccessToken(context.Context) (Token, error) {
	if t.err != nil {
		return Token{}, t.err
	}
	return Token{Value: t.token}, nil
}

// seen is one request as the stub upstream received it.
type seen struct {
	method  string
	host    string
	path    string
	escaped string
	query   string
	header  http.Header
	body    []byte
}

// upstream is a recording portal. The count is what proves a refused request
// made no traffic, so it is atomic rather than read after the fact.
type upstream struct {
	server *httptest.Server
	mu     sync.Mutex
	all    []seen
}

func newUpstream(t *testing.T, status int, body string, header map[string]string) *upstream {
	t.Helper()
	u := &upstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("upstream read: %v", err)
		}
		u.mu.Lock()
		u.all = append(u.all, seen{
			method:  r.Method,
			host:    r.Host,
			path:    r.URL.Path,
			escaped: r.URL.EscapedPath(),
			query:   r.URL.RawQuery,
			header:  r.Header.Clone(),
			body:    data,
		})
		u.mu.Unlock()
		for name, value := range header {
			w.Header().Set(name, value)
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.all)
}

func (u *upstream) last(t *testing.T) seen {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.all) == 0 {
		t.Fatal("the upstream saw no request")
	}
	return u.all[len(u.all)-1]
}

// healthyStub is the default injected /health report for tests that are not
// about health. A healthy answer has to be explicit: the zero Health fails
// closed to 503.
func healthyStub(context.Context) Health {
	return Health{
		OK:           true,
		State:        HealthStateOK,
		JournalPhase: HealthJournalNone,
		CheckedAt:    time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
	}
}

func newServer(t *testing.T, up *upstream, tokens AccessTokens) *Server {
	t.Helper()
	base, err := url.Parse(up.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokens, Health: healthyStub})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// answer is one request driven through the handler, with the fields the gate
// reads set explicitly rather than inferred from a URL.
type request struct {
	method string
	target string
	host   string
	header map[string]string
	body   string
}

func do(s *Server, r request) *httptest.ResponseRecorder {
	host := r.host
	if host == "" {
		host = "127.0.0.1:8686"
	}
	// The URL is only a carrier: the gate reads r.Host, and a malformed Host
	// cannot be written into a URL without the parser rejecting it first.
	req := httptest.NewRequest(r.method, "http://127.0.0.1:8686"+r.target, strings.NewReader(r.body))
	req.Host = host
	for name, value := range r.header {
		req.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func TestRoutes(t *testing.T) {
	// The table below can only prove what it names. Widening the surface by
	// adding a route must fail here even if no case covers the new path.
	if len(routes) != 5 {
		t.Fatalf("the request surface is %d routes, want 5: %v", len(routes), routes)
	}
	cases := []struct {
		name   string
		req    request
		status int
		fwd    bool
	}{
		{"chat completions", request{method: "POST", target: "/v1/chat/completions"}, 200, true},
		{"completions", request{method: "POST", target: "/v1/completions"}, 200, true},
		{"embeddings", request{method: "POST", target: "/v1/embeddings"}, 200, true},
		{"models", request{method: "GET", target: "/v1/models"}, 200, true},
		{"models with a query", request{method: "GET", target: "/v1/models?after=x"}, 200, true},
		{"health is answered locally", request{method: "GET", target: "/health"}, 200, false},
		{"health with a query is answered locally", request{method: "GET", target: "/health?x=1"}, 200, false},
		{"health post is not forwarded", request{method: "POST", target: "/health"}, 404, false},
		{"health head is not answered", request{method: "HEAD", target: "/health"}, 404, false},
		{"chat by GET", request{method: "GET", target: "/v1/chat/completions"}, 404, false},
		{"models by POST", request{method: "POST", target: "/v1/models"}, 404, false},
		{"trailing slash", request{method: "POST", target: "/v1/chat/completions/"}, 404, false},
		{"health trailing slash", request{method: "GET", target: "/health/"}, 404, false},
		{"upper-case path", request{method: "POST", target: "/V1/chat/completions"}, 404, false},
		{"longer path", request{method: "POST", target: "/v1/chat/completions/extra"}, 404, false},
		{"dot-dot", request{method: "POST", target: "/v1/chat/../completions"}, 404, false},
		{"root", request{method: "GET", target: "/"}, 404, false},
		{"without the version", request{method: "POST", target: "/chat/completions"}, 404, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, 200, `{"ok":true}`, nil)
			w := do(newServer(t, up, tokenStub{token: "tok"}), c.req)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, c.status, w.Body.String())
			}
			if got := up.count(); (got > 0) != c.fwd {
				t.Fatalf("upstream requests = %d, want forwarded=%v", got, c.fwd)
			}
			if !c.fwd {
				if got := w.Header().Get("Content-Type"); got != "application/json" {
					t.Fatalf("local answer content-type = %q", got)
				}
				if c.status == 200 {
					if !strings.Contains(w.Body.String(), `"ok":true`) {
						t.Fatalf("health body = %s", w.Body.String())
					}
				} else if !strings.Contains(w.Body.String(), `"not_found"`) {
					t.Fatalf("refusal body = %s", w.Body.String())
				}
			}
		})
	}
}

func TestHostGate(t *testing.T) {
	cases := []struct {
		host   string
		status int
	}{
		{"127.0.0.1:8686", 200},
		{"localhost:8686", 200},
		{"LOCALHOST.:8686", 200},
		{"[::1]:8686", 200},
		{"[0:0:0:0:0:0:0:1]:8686", 200},
		{"[::ffff:127.0.0.1]:8686", 200},
		{"127.0.0.1:08686", 200},

		{"evil.com:8686", 403},
		{"127.0.0.1.evil.com:8686", 403},
		{"127.0.0.1:8687", 403},
		{"127.0.0.1", 403},
		{"localhost", 403},
		{"[::1]", 403},
		{"127.0.0.1:", 403},
		{"::1:8686", 403},
		{"[::1:8686", 403},
		{"user@127.0.0.1:8686", 403},
		{"127.0.0.1:8686/x", 403},
		{"127.0.0.1:8686?x", 403},
		{"127.0.0.1:8686#x", 403},
		{"127.0.0.1:8686\t", 403},
		{" 127.0.0.1:8686", 403},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			up := newUpstream(t, 200, "{}", nil)
			w := do(newServer(t, up, tokenStub{token: "tok"}), request{
				method: "GET", target: "/v1/models", host: c.host,
			})
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, c.status, w.Body.String())
			}
			if c.status == 403 {
				if up.count() != 0 {
					t.Fatalf("a refused authority made %d upstream requests", up.count())
				}
				if !strings.Contains(w.Body.String(), `"host_not_allowed"`) {
					t.Fatalf("refusal body = %s", w.Body.String())
				}
			}
		})
	}
}

func TestOriginGate(t *testing.T) {
	cases := []struct {
		origin string
		status int
	}{
		{"", 200},
		{"http://127.0.0.1:8686", 200},
		{"http://127.0.0.1:8686/", 200},

		{"null", 403},
		{"https://127.0.0.1:8686", 403},
		{"http://localhost:8686", 403},
		{"http://127.0.0.1:8687", 403},
		{"http://127.0.0.1", 403},
		{"http://127.0.0.1:8686.evil.com", 403},
		{"http://user@127.0.0.1:8686", 403},
		{"http://[::1]:8686", 403},
	}
	for _, c := range cases {
		t.Run(c.origin, func(t *testing.T) {
			up := newUpstream(t, 200, "{}", nil)
			w := do(newServer(t, up, tokenStub{token: "tok"}), request{
				method: "GET", target: "/v1/models", header: map[string]string{"Origin": c.origin},
			})
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, c.status, w.Body.String())
			}
			if c.status == 403 {
				if up.count() != 0 {
					t.Fatalf("a refused origin made %d upstream requests", up.count())
				}
				if !strings.Contains(w.Body.String(), `"origin_not_allowed"`) {
					t.Fatalf("refusal body = %s", w.Body.String())
				}
			}
		})
	}
}

func TestFetchSiteGate(t *testing.T) {
	cases := []struct {
		site   string
		status int
	}{
		{"", 200},
		{"none", 200},
		{"same-origin", 200},

		{"same-site", 403},
		{"cross-site", 403},
		{"NONE", 403},
		{"none, same-origin", 403},
	}
	for _, c := range cases {
		t.Run(c.site, func(t *testing.T) {
			up := newUpstream(t, 200, "{}", nil)
			w := do(newServer(t, up, tokenStub{token: "tok"}), request{
				method: "GET", target: "/v1/models", header: map[string]string{"Sec-Fetch-Site": c.site},
			})
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, c.status, w.Body.String())
			}
			if c.status == 403 && up.count() != 0 {
				t.Fatalf("a refused fetch site made %d upstream requests", up.count())
			}
		})
	}
}

func TestForwardedRequestHeaders(t *testing.T) {
	up := newUpstream(t, 200, `{"ok":true}`, map[string]string{
		"Content-Type":    "application/json",
		"X-Upstream-Keep": "yes",
		"Connection":      "X-Upstream-Drop",
		"X-Upstream-Drop": "no",
	})
	s := newServer(t, up, tokenStub{token: "tok-abc"})
	w := do(s, request{
		method: "POST", target: "/v1/chat/completions",
		header: map[string]string{
			"Authorization":       "Bearer client-secret",
			"Accept-Encoding":     "gzip, br",
			"Connection":          "X-Drop",
			"X-Drop":              "no",
			"Keep-Alive":          "timeout=5",
			"Proxy-Authorization": "Basic cHJveHk=",
			"Te":                  "trailers",
			"Upgrade":             "h2c",
			"Content-Type":        "application/json",
			"X-Keep":              "yes",
			"Cookie":              "session=abc",
			"X-Forwarded-For":     "1.2.3.4",
			"Forwarded":           "for=1.2.3.4",
		},
		body: `{"model":"x"}`,
	})
	if w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	got := up.last(t)
	if string(got.body) != `{"model":"x"}` {
		t.Fatalf("upstream body = %q", got.body)
	}
	if h := got.header.Get("Authorization"); h != "Bearer tok-abc" {
		t.Fatalf("upstream authorization = %q", h)
	}
	if h := got.header.Get("Accept-Encoding"); h != "identity" {
		t.Fatalf("upstream accept-encoding = %q", h)
	}
	for _, name := range []string{"X-Drop", "Keep-Alive", "Proxy-Authorization", "Te", "Upgrade",
		"Cookie", "X-Forwarded-For", "Forwarded"} {
		if v := got.header.Get(name); v != "" {
			t.Fatalf("%s reached upstream: %q", name, v)
		}
	}
	if h := got.header.Get("X-Keep"); h != "yes" {
		t.Fatalf("X-Keep = %q", h)
	}
	if h := got.header.Get("Content-Type"); h != "application/json" {
		t.Fatalf("Content-Type = %q", h)
	}
	if want := strings.TrimPrefix(up.server.URL, "http://"); got.host != want {
		t.Fatalf("upstream Host = %q, want %q", got.host, want)
	}
	for name, values := range got.header {
		for _, value := range values {
			if strings.Contains(value, "client-secret") || strings.Contains(value, "cHJveHk=") {
				t.Fatalf("%s carried a client credential upstream: %s: %s", name, name, value)
			}
		}
	}
	if got.query != "" {
		t.Fatalf("a POST without a query gained one: %q", got.query)
	}
}

func TestForwardedQueryAndResponseHeaders(t *testing.T) {
	// No Transfer-Encoding here on purpose: when the upstream is chunked, Go
	// moves Content-Length out of the header and the copy/keep distinction
	// disappears. A declared length is the case that can lie.
	up := newUpstream(t, 200, `{"id":"cmpl-1"}`, map[string]string{
		"Content-Type":    "application/json",
		"X-Upstream-Keep": "yes",
		"Connection":      "X-Upstream-Drop",
		"X-Upstream-Drop": "no",
		"Content-Length":  "15", // exactly the body below
	})
	w := do(newServer(t, up, tokenStub{token: "tok"}), request{
		method: "GET", target: "/v1/models?after=model-1",
	})
	if w.Code != 200 {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if got := up.last(t); got.query != "after=model-1" {
		t.Fatalf("upstream query = %q", got.query)
	}
	if w.Body.String() != `{"id":"cmpl-1"}` {
		t.Fatalf("body = %q", w.Body.String())
	}
	if v := w.Header().Get("X-Upstream-Keep"); v != "yes" {
		t.Fatalf("X-Upstream-Keep = %q", v)
	}
	for _, name := range []string{"X-Upstream-Drop", "Content-Length", "Transfer-Encoding", "Connection"} {
		if v := w.Header().Get(name); v != "" {
			t.Fatalf("%s reached the client: %q", name, v)
		}
	}
}

func TestTokenSourceFailureIs503(t *testing.T) {
	cases := []struct {
		name   string
		tokens AccessTokens
	}{
		{"no credential", tokenStub{err: errors.New("no credential: /home/x/.hermes/auth.json does not exist")}},
		{"an empty token", tokenStub{token: ""}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, 200, "{}", nil)
			s := newServer(t, up, c.tokens)
			w := do(s, request{method: "GET", target: "/v1/models"})
			if w.Code != 503 {
				t.Fatalf("status = %d, want 503", w.Code)
			}
			if up.count() != 0 {
				t.Fatalf("a request with no token made %d upstream requests", up.count())
			}
			if !strings.Contains(w.Body.String(), `"credential_unavailable"`) {
				t.Fatalf("body = %s", w.Body.String())
			}
		})
	}
}

func TestUpstreamUnreachableIs502(t *testing.T) {
	up := newUpstream(t, 200, "{}", nil)
	base, err := url.Parse(up.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	up.server.Close() // the address is now refused, not answered

	var logs strings.Builder
	s, err := New(Config{
		Upstream: base,
		Addr:     "127.0.0.1:8686",
		Tokens:   tokenStub{token: "super-secret-token"},
		Logger:   log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	w := do(s, request{method: "GET", target: "/v1/models"})
	if w.Code != 502 {
		t.Fatalf("status = %d, want 502: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"upstream_unavailable"`) {
		t.Fatalf("body = %s", w.Body.String())
	}
	if strings.Contains(logs.String(), "super-secret-token") {
		t.Fatalf("the access token reached the log: %s", logs.String())
	}
}

func TestBodyLimit(t *testing.T) {
	up := newUpstream(t, 200, "{}", nil)
	s := newServer(t, up, tokenStub{token: "tok"})

	t.Run("declared length", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://127.0.0.1:8686/v1/chat/completions", strings.NewReader("small"))
		req.Host = "127.0.0.1:8686"
		req.ContentLength = maxBody + 1
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 413 {
			t.Fatalf("status = %d, want 413", w.Code)
		}
		if up.count() != 0 {
			t.Fatalf("an oversized request made %d upstream requests", up.count())
		}
	})

	t.Run("unreadable body", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://127.0.0.1:8686/v1/chat/completions", nil)
		req.Host = "127.0.0.1:8686"
		req.Body = io.NopCloser(failingReader{})
		req.ContentLength = -1
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 400 {
			t.Fatalf("status = %d, want 400: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"request_unreadable"`) {
			t.Fatalf("body = %s", w.Body.String())
		}
		if up.count() != 0 {
			t.Fatalf("an unreadable request made %d upstream requests", up.count())
		}
	})

	t.Run("chunked length", func(t *testing.T) {
		body := strings.Repeat("x", maxBody+1)
		req := httptest.NewRequest("POST", "http://127.0.0.1:8686/v1/chat/completions", strings.NewReader(body))
		req.Host = "127.0.0.1:8686"
		req.ContentLength = -1
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 413 {
			t.Fatalf("status = %d, want 413", w.Code)
		}
		if up.count() != 0 {
			t.Fatalf("an oversized chunked request made %d upstream requests", up.count())
		}
	})
}

func TestLogCarriesNoBodyOrToken(t *testing.T) {
	up := newUpstream(t, 201, `{"answer":"SECRET RESPONSE"}`, nil)
	var logs strings.Builder
	base, err := url.Parse(up.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Upstream: base,
		Addr:     "127.0.0.1:8686",
		Tokens:   tokenStub{token: "tok-abc"},
		Logger:   log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	w := do(s, request{
		method: "POST", target: "/v1/chat/completions",
		header: map[string]string{"Authorization": "Bearer client-secret"},
		body:   "SECRET PROMPT",
	})
	if w.Code != 201 {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	out := logs.String()
	for _, secret := range []string{"SECRET PROMPT", "SECRET RESPONSE", "client-secret", "tok-abc"} {
		if strings.Contains(out, secret) {
			t.Fatalf("the log contains %q: %s", secret, out)
		}
	}
	for _, want := range []string{"POST", "/v1/chat/completions", "201"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the log does not name %q: %s", want, out)
		}
	}
}

func TestNewValidatesItsPolicy(t *testing.T) {
	good, err := url.Parse("https://inference.example")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		cfg  Config
	}{
		{"no upstream", Config{Addr: "127.0.0.1:8686", Tokens: tokenStub{}}},
		{"bad scheme", Config{Upstream: mustURL(t, "ftp://x"), Addr: "127.0.0.1:8686", Tokens: tokenStub{}}},
		{"user info", Config{Upstream: mustURL(t, "https://user@x"), Addr: "127.0.0.1:8686", Tokens: tokenStub{}}},
		{"query", Config{Upstream: mustURL(t, "https://x/?a=b"), Addr: "127.0.0.1:8686", Tokens: tokenStub{}}},
		{"no port", Config{Upstream: good, Addr: "127.0.0.1", Tokens: tokenStub{}}},
		{"port zero", Config{Upstream: good, Addr: "127.0.0.1:0", Tokens: tokenStub{}}},
		{"port is not a number", Config{Upstream: good, Addr: "127.0.0.1:8686x", Tokens: tokenStub{}}},
		{"port is too large", Config{Upstream: good, Addr: "127.0.0.1:65536", Tokens: tokenStub{}}},
		{"wildcard bind", Config{Upstream: good, Addr: "0.0.0.0:8686", Tokens: tokenStub{}}},
		{"public bind", Config{Upstream: good, Addr: "192.168.1.2:8686", Tokens: tokenStub{}}},
		{"other loopback", Config{Upstream: good, Addr: "127.0.0.2:8686", Tokens: tokenStub{}}},
		{"hostname bind", Config{Upstream: good, Addr: "example.com:8686", Tokens: tokenStub{}}},
		{"no tokens", Config{Upstream: good, Addr: "127.0.0.1:8686"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := New(c.cfg); err == nil {
				t.Fatal("New accepted a config with no policy")
			}
		})
	}
	if _, err := New(Config{Upstream: good, Addr: "127.0.0.1:8686", Tokens: tokenStub{}}); err != nil {
		t.Fatalf("a complete config was refused: %v", err)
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

// failingReader is a body that is cut before it can be read: the client
// disconnected mid-upload.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// TestTruncatedUpstreamAbortsTheResponse drives the handler through a real HTTP
// server, because the failure this pins is about framing: after the status is
// sent, returning normally lets Go finish the chunked body, and the client sees
// a clean end-of-body for half an answer. The upstream is hijacked and closed,
// so its chunked stream never gets a terminating chunk.
func TestTruncatedUpstreamAbortsTheResponse(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		fmt.Fprint(w, "data: {\"x\":1}\n\n")
		w.(http.Flusher).Flush()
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
	s, err := New(Config{Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokenStub{token: "tok"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()

	client := srv.Client()
	client.Timeout = 5 * time.Second // a hang is a failure, not a wait
	req, err := http.NewRequest("GET", srv.URL+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:8686" // the listener is on an ephemeral port; the gate reads Host
	resp, err := client.Do(req)
	if err != nil {
		// The refusal reached the client as a broken connection, not as half an
		// answer. That is the honest outcome when the handler never flushed.
		return
	}
	defer resp.Body.Close()
	// If the status did arrive, the body must not end cleanly: a clean EOF is a
	// complete-looking answer made of half a completion.
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("a response cut mid-body ended with a clean EOF")
	}
}

func TestCleanUpstreamCompletesNormally(t *testing.T) {
	up := newUpstream(t, 200, "data: {\"x\":1}\n\n", nil)
	srv := httptest.NewServer(newServer(t, up, tokenStub{token: "tok"}))
	defer srv.Close()

	client := srv.Client()
	client.Timeout = 5 * time.Second
	req, err := http.NewRequest("GET", srv.URL+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:8686"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("a complete response did not end cleanly: %v", err)
	}
	if string(body) != "data: {\"x\":1}\n\n" {
		t.Fatalf("body = %q", body)
	}
}

func TestUpstreamPathPrefixIsPreserved(t *testing.T) {
	cases := []struct {
		name     string
		prefix   string
		wantPath string
		wantEsc  string
	}{
		{"no prefix", "", "/v1/models", "/v1/models"},
		{"plain prefix", "/prefix", "/prefix/v1/models", "/prefix/v1/models"},
		{"escaped prefix", "/tenant%2Fname", "/tenant/name/v1/models", "/tenant%2Fname/v1/models"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, 200, "{}", nil)
			base, err := url.Parse(up.server.URL + c.prefix)
			if err != nil {
				t.Fatal(err)
			}
			s, err := New(Config{Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokenStub{token: "tok"}})
			if err != nil {
				t.Fatal(err)
			}
			w := do(s, request{method: "GET", target: "/v1/models"})
			if w.Code != 200 {
				t.Fatalf("status = %d: %s", w.Code, w.Body.String())
			}
			got := up.last(t)
			if got.path != c.wantPath {
				t.Fatalf("upstream path = %q, want %q", got.path, c.wantPath)
			}
			if got.escaped != c.wantEsc {
				t.Fatalf("upstream escaped path = %q, want %q", got.escaped, c.wantEsc)
			}
		})
	}
}

// TestUpstreamRequestIsNotReplayable: a rewindable body plus an Idempotency-Key
// lets Go's transport send the same POST twice, and the first one may have
// reached the portal. The explicit 401 retry rebuilds the body, so this layer
// must not offer the transport a second copy.
func TestUpstreamRequestIsNotReplayable(t *testing.T) {
	up := newUpstream(t, 200, "{}", nil)
	s := newServer(t, up, tokenStub{token: "tok"})
	r := httptest.NewRequest("POST", "http://127.0.0.1:8686/v1/chat/completions", strings.NewReader(`{"model":"x"}`))
	r.Host = "127.0.0.1:8686"
	r.Header.Set("Idempotency-Key", "abc")
	req, err := s.upstreamRequest(r, []byte(`{"model":"x"}`), "tok")
	if err != nil {
		t.Fatal(err)
	}
	if req.GetBody != nil {
		t.Fatal("the transport may replay this POST")
	}
	if req.Body == nil {
		t.Fatal("the first attempt has no body")
	}
	if req.Header.Get("Idempotency-Key") != "abc" {
		t.Fatal("the caller's idempotency header was dropped")
	}
}

func TestDrillClientHasNoEnvironmentProxy(t *testing.T) {
	if tr, ok := NewClient().Transport.(*http.Transport); !ok || tr.Proxy == nil {
		t.Fatal("the default client does not honour the environment proxy")
	}
	if tr, ok := NewDrillClient().Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatal("the drill client can be proxied")
	}
}
