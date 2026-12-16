// Package drill is the stub Nous Portal the crash drills and the login tests
// run against. It is the only other package allowed to mention the token
// endpoint, and nothing in production imports it.
//
// It lies the way the real portal lies, in four specific ways:
//
//   - it rotates on every success, and the previous refresh token stops working;
//   - a second attempt with a token it already spent answers refresh_token_reused
//     and revokes the chain, which is what makes a second POST fatal rather than
//     slow;
//   - it can consume the token and then hang, so the client learns nothing about
//     an outcome that already happened;
//   - it can answer 500, 428, 403 with the Vercel edge header, or a terminal 403
//     without rotating, so "the portal refused" and "the portal was never asked"
//     are distinguishable.
//
// It counts POSTs, and GET /drill/state reports the count and the chain. Every
// claim of "exactly one refresh" in a drill is that counter, not an impression.
package drill

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
)

// Mode is what the next POST answers. Rotate is the honest portal.
type Mode int

const (
	// Rotate answers 200 and rotates both tokens.
	Rotate Mode = iota
	// Answer500 answers 500 and does not rotate.
	Answer500
	// Answer428 answers 428 and does not rotate.
	Answer428
	// Edge403 answers 403 with x-vercel-mitigated: the edge refused the
	// request, the grant was never consulted. Retryable.
	Edge403
	// Deny403 answers 403 with invalid_grant and no edge header. Terminal.
	Deny403
	// HangAfterRotate rotates, then answers nothing until Release or the client
	// gives up. The worst case: the rotation happened and the client cannot
	// know.
	HangAfterRotate
)

// Mode names, for a flag and for a drill log that a human reads.
var modeNames = map[string]Mode{
	"rotate":  Rotate,
	"500":     Answer500,
	"428":     Answer428,
	"edge403": Edge403,
	"deny403": Deny403,
	"hang":    HangAfterRotate,
}

// ParseMode maps a flag value to a Mode.
func ParseMode(s string) (Mode, bool) {
	m, ok := modeNames[strings.ToLower(s)]
	return m, ok
}

// State is what GET /drill/state reports: everything a drill asserts on,
// readable from a shell without parsing a log.
type State struct {
	Posts   int    `json:"posts"`
	Mode    string `json:"mode"`
	Access  string `json:"access"`
	Refresh string `json:"refresh"`
	Revoked bool   `json:"revoked"`
}

// Portal is the stub's state and behaviour. It implements http.Handler.
//
// Use New for an in-process test, NewPortal for a server you run yourself
// (the drill's stubd), so the same state machine is behind both.
type Portal struct {
	mu      sync.Mutex
	mode    Mode
	access  string
	refresh string
	spent   map[string]bool
	revoked bool
	posts   int
	seq     int

	releaseOnce sync.Once
	release     chan struct{}
}

// NewPortal returns a portal seeded with a first-generation credential, without
// starting a listener.
func NewPortal() *Portal {
	return &Portal{
		mode:    Rotate,
		access:  "drill-access-1",
		refresh: "drill-refresh-1",
		spent:   make(map[string]bool),
		seq:     1,
		release: make(chan struct{}),
	}
}

// Seed replaces the chain, so a drill can copy a keryx-written authority into a
// temp dir and start the stub holding the same refresh token.
func (p *Portal) Seed(access, refresh string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.access, p.refresh = access, refresh
	p.spent = make(map[string]bool)
	p.revoked = false
}

// SetMode chooses what the next POST answers. Set it before the request; the
// handler reads it under the lock.
func (p *Portal) SetMode(m Mode) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = m
}

// Posts is how many POSTs reached the token endpoint, including rejected ones.
func (p *Portal) Posts() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.posts
}

// Tokens returns the currently valid pair.
func (p *Portal) Tokens() (access, refresh string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.access, p.refresh
}

// Revoked reports whether a reuse attempt burned the chain. Once true, every
// token is refused, as on the real portal.
func (p *Portal) Revoked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.revoked
}

// State is the snapshot GET /drill/state answers with.
func (p *Portal) State() State {
	p.mu.Lock()
	defer p.mu.Unlock()
	return State{
		Posts:   p.posts,
		Mode:    modeName(p.mode),
		Access:  p.access,
		Refresh: p.refresh,
		Revoked: p.revoked,
	}
}

func modeName(m Mode) string {
	for name, v := range modeNames {
		if v == m {
			return name
		}
	}
	return "unknown"
}

// Release unblocks a handler parked in HangAfterRotate. Safe to call more than
// once and before anything hangs.
func (p *Portal) Release() {
	p.releaseOnce.Do(func() { close(p.release) })
}

// ServeHTTP routes the three paths the stub answers: the token endpoint, the
// state snapshot, and a 404 for everything else.
func (p *Portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/oauth/token":
		p.serveToken(w, r)
	case "/drill/state":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.State())
	case "/drill/mode":
		// A drill has to switch mid-run: rotate once, then refuse, then hang.
		if name := r.URL.Query().Get("mode"); name != "" {
			m, ok := ParseMode(name)
			if !ok {
				answerError(w, http.StatusBadRequest, "unknown_mode", "mode is one of rotate, 500, 428, edge403, deny403, hang")
				return
			}
			p.SetMode(m)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.State())
	case "/drill/release":
		p.Release()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.State())
	default:
		http.NotFound(w, r)
	}
}

// Server is a Portal behind an httptest listener, for in-process tests.
type Server struct {
	*Portal
	srv *httptest.Server
}

// New starts a portal on a loopback port and returns it with its URL.
func New() *Server {
	p := NewPortal()
	srv := httptest.NewServer(p)
	return &Server{Portal: p, srv: srv}
}

// URL is the base URL, e.g. http://127.0.0.1:41234.
func (s *Server) URL() string { return s.srv.URL }

// Close stops the listener and unblocks a hanging handler.
func (s *Server) Close() {
	s.Release()
	s.srv.Close()
}

// Refresh posts a refresh request the way Keryx does: the token in
// x-nous-refresh-token, grant_type and client_id in the form. The caller closes
// the body.
func (s *Server) Refresh(ctx context.Context, refreshToken string) (*http.Response, error) {
	return PostRefresh(ctx, s.URL(), refreshToken, http.DefaultClient)
}

// PostRefresh is the same request against any base URL, so stubd can be driven
// from a test or a shell-made client.
func PostRefresh(ctx context.Context, baseURL, refreshToken string, c *http.Client) (*http.Response, error) {
	form := url.Values{
		"grant_type": {"refresh_token"},
		"client_id":  {"hermes-cli"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/oauth/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("x-nous-refresh-token", refreshToken)
	return c.Do(req)
}

func (p *Portal) serveToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	p.mu.Lock()
	p.posts++
	p.mu.Unlock()

	if err := r.ParseForm(); err != nil {
		answerError(w, http.StatusBadRequest, "invalid_request", "body is not a form")
		return
	}
	if r.PostForm.Get("grant_type") != "refresh_token" {
		answerError(w, http.StatusBadRequest, "invalid_request", "grant_type must be refresh_token")
		return
	}
	if r.PostForm.Get("client_id") != "hermes-cli" {
		answerError(w, http.StatusBadRequest, "invalid_request", "unknown client_id")
		return
	}
	token := r.Header.Get("x-nous-refresh-token")
	if token == "" {
		// The real portal takes it from the header only. A body-only request
		// must fail loudly here too, or a client bug hides until cutover.
		answerError(w, http.StatusBadRequest, "invalid_request", "missing x-nous-refresh-token")
		return
	}

	p.mu.Lock()
	switch {
	case p.revoked:
		p.mu.Unlock()
		answerError(w, http.StatusBadRequest, "refresh_token_reused", "the chain was revoked")
		return
	case p.spent[token]:
		p.revoked = true
		p.mu.Unlock()
		answerError(w, http.StatusBadRequest, "refresh_token_reused", "refresh token already used")
		return
	case token != p.refresh:
		p.mu.Unlock()
		answerError(w, http.StatusBadRequest, "invalid_grant", "refresh token is not current")
		return
	}

	mode := p.mode
	if mode == Rotate || mode == HangAfterRotate {
		p.spent[token] = true
		p.seq++
		p.access = fmt.Sprintf("drill-access-%d", p.seq)
		p.refresh = fmt.Sprintf("drill-refresh-%d", p.seq)
	}
	access, refresh := p.access, p.refresh
	p.mu.Unlock()

	switch mode {
	case Answer500:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "<html><body>Internal Server Error</body></html>")
	case Answer428:
		answerError(w, http.StatusPreconditionRequired, "challenge_required", "complete the challenge")
	case Edge403:
		w.Header().Set("x-vercel-mitigated", "challenge")
		answerError(w, http.StatusForbidden, "", "edge refused the request")
	case Deny403:
		answerError(w, http.StatusForbidden, "invalid_grant", "the grant was revoked")
	case HangAfterRotate:
		// The token is already spent. Answer nothing: the client must treat this
		// as unknown, and must not post again.
		select {
		case <-p.release:
		case <-r.Context().Done():
		}
	default:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token":  access,
			"refresh_token": refresh,
			"token_type":    "Bearer",
			"expires_in":    3600,
			"scope":         "inference:invoke",
		})
	}
}

func answerError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]string{"error_description": description}
	if code != "" {
		body["error"] = code
	}
	json.NewEncoder(w).Encode(body)
}
