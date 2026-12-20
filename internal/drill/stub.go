// Package drill is the stub Nous Portal the crash drills and the login tests
// run against. It is the only other package allowed to mention the token
// endpoint, and nothing in production imports it.
//
// It lies the way the real portal lies, in five specific ways:
//
//   - it rotates on every success, and the previous refresh token stops working;
//   - a second attempt with a token it already spent answers refresh_token_reused
//     and revokes the chain, which is what makes a second POST fatal rather than
//     slow;
//   - it can consume the token and then hang, so the client learns nothing about
//     an outcome that already happened;
//   - it can answer 500, 428, 403 with the Vercel edge header, or a terminal 403
//     without rotating, so "the portal refused" and "the portal was never asked"
//     are distinguishable;
//   - it can rotate and *then* answer 500, which is the ambiguous case the
//     journal exists for: the proxy in front of the portal failed after the
//     grant was spent.
//
// It counts POSTs, and GET /drill/state reports the count, the chain's
// fingerprints and whether it is burnt. Every claim of "exactly one refresh" in
// a drill is that counter, not an impression.
package drill

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

// Mode is what the next POST answers. Rotate is the honest portal.
type Mode int

const (
	// Rotate answers 200 and rotates both tokens.
	Rotate Mode = iota
	// Answer500 answers 500 and does not rotate.
	Answer500
	// Answer500After rotates, then answers 500. This is the 5xx that arrives
	// after the grant was spent. Keryx classifies it only as possibly spent,
	// keeps the answered journal, and refuses a retry without another POST, so
	// the chain stays unrevoked until a new login replaces the grant.
	Answer500After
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

// deviceGrantType is RFC 8628's poll grant. It is the same string keryx sends;
// a stub that spelled it differently would pass a client that would fail live.
const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// modeNames is the flag and query vocabulary, and the only way to reach a Mode
// from outside this package.
var modeNames = map[string]Mode{
	"rotate":   Rotate,
	"500":      Answer500,
	"500after": Answer500After,
	"428":      Answer428,
	"edge403":  Edge403,
	"deny403":  Deny403,
	"hang":     HangAfterRotate,
}

// ParseMode maps a flag value to a Mode.
func ParseMode(s string) (Mode, bool) {
	m, ok := modeNames[strings.ToLower(s)]
	return m, ok
}

// State is what GET /drill/state reports: everything a drill asserts on,
// readable from a shell. It carries fingerprints, never tokens: a drill runs
// beside a live credential and its output ends up in issue comments.
type State struct {
	Posts              int    `json:"posts"`
	Upstream           int    `json:"upstream"`
	Mode               string `json:"mode"`
	AccessFingerprint  string `json:"access_fp"`
	RefreshFingerprint string `json:"refresh_fp"`
	Revoked            bool   `json:"revoked"`
}

// Portal is the stub's state and behaviour. It implements http.Handler.
//
// Use New for an in-process test, NewPortal for a server you run yourself
// (the drill's stubd), so the same state machine is behind both.
type Portal struct {
	mu       sync.Mutex
	mode     Mode
	access   string
	refresh  string
	spent    map[string]bool
	revoked  bool
	posts    int
	upstream int
	seq      int

	// The device flow: one code per request, approved after devicePending polls
	// answer authorization_pending. A login test that never sees a pending answer
	// would not exercise the state the poll is built for, and a single code per
	// process would make a second login in the same stub impossible: the first
	// code is consumed, so the second poll could only answer invalid_grant.
	deviceCode    string
	userCode      string
	deviceSeq     int
	devicePolls   int
	devicePending int
	deviceDenied  bool
	deviceGranted bool

	// release is the gate a request in HangAfterRotate parks on, and gates is
	// every gate handed out since the last Release. Re-arming swaps in a new
	// gate; without the list, Release would close only the new one and leave a
	// request parked on the old gate forever while reporting success.
	//
	// gates grows by one per re-arm without a release. A drill toggles a handful
	// of times, and a gate is two words, so this is left unbounded rather than
	// pruned: pruning means deciding a gate nobody parks on is dead, which is the
	// distinction that caused the orphan in the first place.
	release chan struct{}
	gates   []chan struct{}
}

// NewPortal returns a portal seeded with a first-generation credential, without
// starting a listener.
func NewPortal() *Portal {
	return &Portal{
		mode:          Rotate,
		access:        "drill-access-1",
		refresh:       "drill-refresh-1",
		spent:         make(map[string]bool),
		seq:           1,
		deviceCode:    "drill-device-code-1",
		userCode:      "DRILL-CODE",
		devicePending: 1,
		release:       make(chan struct{}),
	}
}

// SetDevicePending is how many polls answer authorization_pending before the
// grant. Zero grants on the first poll; that is the path a human who approves
// instantly takes.
func (p *Portal) SetDevicePending(n int) {
	if n < 0 {
		panic("drill: negative device pending count")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.devicePending = n
	p.devicePolls = 0
	p.deviceGranted = false
}

// SetDeviceDenied makes every poll answer access_denied, the human's refusal.
func (p *Portal) SetDeviceDenied(denied bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deviceDenied = denied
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

// SetMode chooses what the next POST answers. An out-of-range Mode panics here
// rather than answering 200 without rotating later: a Mode added without a case
// must fail loudly at the seam, not quietly in the middle of a drill.
//
// Switching to HangAfterRotate re-arms the gate, so one stubd process can run
// more than one crash cycle. The old gate stays in gates so Release can still
// free anyone who was parked on it.
func (p *Portal) SetMode(m Mode) {
	if m < Rotate || m > HangAfterRotate {
		panic(fmt.Sprintf("drill: unknown mode %d", m))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = m
	if m == HangAfterRotate {
		p.release = make(chan struct{})
		p.gates = append(p.gates, p.release)
	}
}

// Mode reports the current answer mode.
func (p *Portal) Mode() Mode {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

// Posts is how many POSTs reached the token endpoint, including rejected ones.
func (p *Portal) Posts() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.posts
}

// UpstreamRequests is how many requests the stub answered as the inference
// endpoint, including ones refused with 401.
func (p *Portal) UpstreamRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.upstream
}

// Tokens returns the currently valid pair. It is for in-process tests that drive
// the stub directly; the HTTP surface reports fingerprints instead.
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
		Posts:              p.posts,
		Upstream:           p.upstream,
		Mode:               modeName(p.mode),
		AccessFingerprint:  cred.Fingerprint(p.access),
		RefreshFingerprint: cred.Fingerprint(p.refresh),
		Revoked:            p.revoked,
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

// Release unblocks every handler parked in HangAfterRotate, including ones
// parked before a re-arm, and is safe to call more than once and before anything
// hangs.
//
// A released handler aborts its connection rather than answering: a client that
// gave up must not later read "200 OK" for a POST the portal consumed and never
// answered.
func (p *Portal) Release() {
	// Select and close under the same lock that closes a gate: releasing the
	// lock first let two callers both take the default branch and the second
	// close panicked ("close of closed channel").
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, g := range p.gates {
		select {
		case <-g:
		default:
			close(g)
		}
	}
	p.gates = nil
	// The gate handed out by NewPortal is not in gates until a re-arm, so close
	// it here too; a released Gate must never be left open.
	select {
	case <-p.release:
	default:
		close(p.release)
	}
}

// ServeHTTP routes the paths the stub answers: the token endpoint, the state
// snapshot, the mode switch, the release gate, the four inference routes a
// drilled daemon forwards to its loopback upstream, and a 404 for everything
// else.
func (p *Portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/oauth/token":
		p.serveToken(w, r)
	case "/api/oauth/device/code":
		p.serveDeviceCode(w, r)
	case "/drill/state":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.State())
	case "/drill/mode":
		// A drill has to switch mid-run: rotate once, then refuse, then hang.
		if name := r.URL.Query().Get("mode"); name != "" {
			m, ok := ParseMode(name)
			if !ok {
				answerError(w, http.StatusBadRequest, "unknown_mode", "mode is one of "+modeList())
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
	case "/v1/models", "/v1/chat/completions", "/v1/completions", "/v1/embeddings":
		p.serveInference(w, r)
	default:
		http.NotFound(w, r)
	}
}

// serveInference is the stub's inference half, so `keryx serve --drill
// --portal-url <stub>` can point both its upstream and its portal at one
// loopback process. It accepts only the access token the stub currently holds;
// any other bearer gets the 401 that drives the proxy's refresh path. Requests
// are counted in State.Upstream alongside the token endpoint's Posts.
func (p *Portal) serveInference(w http.ResponseWriter, r *http.Request) {
	wantMethod := http.MethodPost
	if r.URL.Path == "/v1/models" {
		wantMethod = http.MethodGet
	}
	if r.Method != wantMethod {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))

	p.mu.Lock()
	p.upstream++
	valid := !p.revoked && r.Header.Get("Authorization") == "Bearer "+p.access
	p.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if !valid {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"message":"invalid access token","type":"authentication_error"}}`)
		return
	}
	switch r.URL.Path {
	case "/v1/models":
		fmt.Fprint(w, `{"object":"list","data":[{"id":"drill-model","object":"model","owned_by":"drill"}]}`)
	case "/v1/chat/completions":
		fmt.Fprint(w, `{"id":"drill-completion","object":"chat.completion","model":"drill-model","choices":[{"index":0,"message":{"role":"assistant","content":"drill"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	case "/v1/completions":
		fmt.Fprint(w, `{"id":"drill-completion","object":"text_completion","model":"drill-model","choices":[{"index":0,"text":"drill","finish_reason":"stop"}]}`)
	case "/v1/embeddings":
		fmt.Fprint(w, `{"object":"list","data":[{"object":"embedding","embedding":[0.1],"index":0}],"model":"drill-model","usage":{"prompt_tokens":1,"total_tokens":1}}`)
	}
}

func modeList() string {
	names := make([]string, 0, len(modeNames))
	for name := range modeNames {
		names = append(names, name)
	}
	sortStrings(names)
	return strings.Join(names, ", ")
}

// sortStrings keeps the 400 body stable: a test that compares it must not depend
// on map order.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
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
	if r.PostForm.Get("grant_type") == deviceGrantType {
		p.serveDevicePoll(w, r)
		return
	}
	if r.PostForm.Get("grant_type") != "refresh_token" {
		answerError(w, http.StatusBadRequest, "invalid_request", "grant_type must be refresh_token or the device grant")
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
	if mode == Rotate || mode == HangAfterRotate || mode == Answer500After {
		p.spent[token] = true
		// A drill seeds from the authority under test, and that seed can already
		// be named like the next generated pair (seed "drill-refresh-2" while seq
		// is 1). Handing back a token this chain already spent would make the next
		// refresh a reuse, so skip every generated name that is spent.
		p.mintLocked("")
	}
	access, refresh := p.access, p.refresh
	release := p.release
	p.mu.Unlock()

	switch mode {
	case Answer500, Answer500After:
		// Answer500After rotated first: the 5xx a proxy returns after the
		// grant was spent. Keryx cannot prove from a status alone whether the
		// token was spent, so it keeps the answered journal as durable
		// possibly-spent uncertainty and refuses the same grant on the next
		// refresh, boot or 401 without another POST. The chain stays
		// unrevoked; a new login replaces the refresh token and clears the
		// stale journal. Rows R and R2 in scripts/drill-e2e.sh assert this.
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
		// The token is already spent. Answer nothing while parked, and abort the
		// connection once released: an empty 200 is a lie a drill would record.
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		panic(http.ErrAbortHandler)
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

// mintLocked advances the chain and returns the new pair. The caller holds mu.
// avoid is a token the new chain must not reissue; the device grant passes the
// current one, because a login replaces the chain instead of spending it and the
// generated name can collide with a seeded authority.
func (p *Portal) mintLocked(avoid string) (string, string) {
	for {
		p.seq++
		candidate := fmt.Sprintf("drill-refresh-%d", p.seq)
		if !p.spent[candidate] && candidate != avoid {
			break
		}
	}
	p.access = fmt.Sprintf("drill-access-%d", p.seq)
	p.refresh = fmt.Sprintf("drill-refresh-%d", p.seq)
	return p.access, p.refresh
}

// serveDeviceCode is the code request: one code, one short human code, and an
// interval short enough that a test does not wait.
func (p *Portal) serveDeviceCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		answerError(w, http.StatusBadRequest, "invalid_request", "body is not a form")
		return
	}
	if r.PostForm.Get("client_id") != "hermes-cli" {
		answerError(w, http.StatusBadRequest, "invalid_request", "unknown client_id")
		return
	}
	// The real portal only issues a code that can invoke inference. A stub that
	// ignored this would let a client that omits the scope pass here and fail live.
	if !strings.Contains(r.PostForm.Get("scope"), "inference:invoke") {
		answerError(w, http.StatusBadRequest, "invalid_scope", "scope must include inference:invoke")
		return
	}
	// A code request is a request: the paste row counts these as well as token
	// POSTs, so a login that asks for a code before it stores stdin is caught.
	p.mu.Lock()
	p.posts++
	p.deviceSeq++
	p.deviceCode = fmt.Sprintf("drill-device-code-%d", p.deviceSeq)
	p.userCode = fmt.Sprintf("DRILL-CODE-%d", p.deviceSeq)
	// A new code is a new approval, so its poll state starts over. The code that
	// came before is not this one, so a client that polls it still gets
	// invalid_grant below: replacing the code is not forgiving a consumed one.
	p.devicePolls = 0
	p.deviceGranted = false
	code, user := p.deviceCode, p.userCode
	p.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"device_code":               code,
		"user_code":                 user,
		"verification_uri":          "https://portal.invalid/device",
		"verification_uri_complete": "https://portal.invalid/device?code=" + url.QueryEscape(user),
		"expires_in":                900,
		"interval":                  1,
	})
}

// serveDevicePoll answers the RFC 8628 poll. The first devicePending requests are
// authorization_pending, which is the state a login spends its time in; then the
// human is treated as approved and the chain advances.
func (p *Portal) serveDevicePoll(w http.ResponseWriter, r *http.Request) {
	if r.PostForm.Get("client_id") != "hermes-cli" {
		answerError(w, http.StatusBadRequest, "invalid_request", "unknown client_id")
		return
	}
	p.mu.Lock()
	if p.deviceDenied {
		p.mu.Unlock()
		answerError(w, http.StatusBadRequest, "access_denied", "the human refused the approval")
		return
	}
	if r.PostForm.Get("device_code") != p.deviceCode {
		p.mu.Unlock()
		answerError(w, http.StatusBadRequest, "invalid_grant", "unknown device code")
		return
	}
	if p.deviceGranted {
		// A real device code is single-use. A stub that grants twice would let a
		// client that polls after success look correct.
		p.mu.Unlock()
		answerError(w, http.StatusBadRequest, "invalid_grant", "the device code was already used")
		return
	}
	if p.devicePolls < p.devicePending {
		p.devicePolls++
		p.mu.Unlock()
		answerError(w, http.StatusBadRequest, "authorization_pending", "not approved yet")
		return
	}
	p.deviceGranted = true
	// A device grant is a new chain, so a revocation of the old one does not
	// apply to it. spent stays: a replayed token from the old chain is still a
	// reuse, and clearing it would make the stub forgive what the portal does not.
	p.revoked = false
	access, refresh := p.mintLocked(p.refresh)
	p.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"access_token":  access,
		"refresh_token": refresh,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"scope":         "inference:invoke",
	})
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
