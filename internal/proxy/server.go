// Package proxy serves one Nous Portal credential on loopback as an
// OpenAI-compatible endpoint.
//
// The shape is deliberately not a generic reverse proxy. Only four routes are
// forwarded (GET /health is answered locally from an injected disk-only check),
// and forwarded requests must first prove they were addressed to this machine:
// a proxy that forwards what it cannot authenticate is how the credential ends
// up in someone else's request. Everything the gate refuses is answered
// locally, so a refused request never becomes upstream traffic.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxBody caps a request body. A completion prompt is large; ten megabytes is
// not, and a proxy that streams an unbounded request into memory is a way to
// make the process swap while holding the credential.
const maxBody = 10 << 20

// routes is the whole request surface, path to the one method it answers.
// Four routes are forwarded upstream; GET /health is answered locally. Wrong
// method and unknown path are the same answer on purpose: a 405 would describe
// which methods exist to a caller that has no business knowing.
var routes = map[string]string{
	"/v1/chat/completions": http.MethodPost,
	"/v1/completions":      http.MethodPost,
	"/v1/embeddings":       http.MethodPost,
	"/v1/models":           http.MethodGet,
	"/health":              http.MethodGet,
}

// Token is one credential the proxy may present upstream: the bearer value and
// the opaque identity of the login chain it came from. Chain is never parsed or
// interpreted here; it rides along from AccessTokens to TokenRotator so the
// credential can refuse a token minted by a different login.
type Token struct {
	Value string
	Chain string
}

// AccessTokens is the proxy's entire view of the credential: the access token
// to present upstream, plus the opaque chain identity to carry back on a 401,
// and nothing else. The daemon supplies the reader; a status surface must never
// be able to satisfy this interface.
type AccessTokens interface {
	AccessToken(ctx context.Context) (Token, error)
}

// TokenRotator is the recovery half of the credential. It is separate from
// AccessTokens so a read-only source is still a complete token source: the
// proxy then forwards a 401 instead of pretending it can fix one.
type TokenRotator interface {
	// Refresh returns a token to retry with after failed was refused. The
	// failed handle includes its opaque chain identity: a token from a
	// different login is never an answer to that 401, and a chain replacement
	// is an error. When another process already rotated the same chain, it
	// returns the current token without redeeming anything; that decision
	// belongs to the credential, and the proxy cannot tell those cases apart —
	// which is the point.
	//
	// The command passes the same credential to Tokens and Rotator, and the
	// adapter asks for the 401 reason, never a forced rotation: force would
	// redeem a token a peer already replaced.
	Refresh(ctx context.Context, failed Token) (Token, error)
}

// Config is everything the server needs. Client and Logger have defaults;
// Upstream, Addr and Tokens are required, because a proxy without any of them
// is a request forwarder with no policy.
type Config struct {
	// Upstream is the portal base URL. Its path, if any, prefixes every route.
	Upstream *url.URL
	// Addr is the listen address actually bound, normally 127.0.0.1:8686. Host
	// and Origin are compared against its port.
	Addr string
	// Tokens supplies the access token a forwarded request carries.
	Tokens AccessTokens
	// Rotator recovers a 401 once. Default: nil, which means a 401 reaches the
	// client as the portal sent it, because a read-only credential cannot fix
	// one.
	Rotator TokenRotator
	// Health backs GET /health. It must be disk-only: no network, no refresh,
	// no writes and no lock-file creation. Default: nil, which makes /health
	// answer 503 with closed UNKNOWN/unknown fields, failing closed rather than
	// reporting a missing check as healthy.
	Health HealthFunc
	// Client is the upstream client. Default: NewClient. A drill must pass
	// NewDrillClient, or an exported HTTP proxy can receive the stub's traffic.
	Client *http.Client
	// Logger receives one line per request, never a body. Default: io.Discard.
	Logger *log.Logger
}

// Server is the loopback-facing handler. It has no listener of its own: the
// command binds, and the same handler is what the tests drive.
type Server struct {
	upstream *url.URL
	port     string
	tokens   AccessTokens
	rotator  TokenRotator
	health   HealthFunc
	client   *http.Client
	logger   *log.Logger
}

// New validates the policy-bearing fields. A proxy that starts with a nil
// upstream or a non-loopback shape would discover the mistake on its first
// request, which is the first time the credential is at stake.
func New(cfg Config) (*Server, error) {
	if cfg.Upstream == nil {
		return nil, errors.New("proxy: upstream URL is required")
	}
	if cfg.Upstream.Scheme != "http" && cfg.Upstream.Scheme != "https" {
		return nil, fmt.Errorf("proxy: upstream scheme %q is not http or https", cfg.Upstream.Scheme)
	}
	if cfg.Upstream.Host == "" || cfg.Upstream.User != nil {
		return nil, fmt.Errorf("proxy: upstream %q is not a plain URL", cfg.Upstream.Redacted())
	}
	if cfg.Upstream.RawQuery != "" || cfg.Upstream.Fragment != "" {
		return nil, fmt.Errorf("proxy: upstream %q must not carry a query or fragment", cfg.Upstream.Redacted())
	}
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("proxy: listen address %q has no usable host and port: %v", cfg.Addr, err)
	}
	// A non-numeric port is not a port: net.Listen would fail later, after the
	// config looked accepted, and the Host gate would compare against a string
	// that can never match. Store the canonical number so 08686 and 8686 are the
	// same port here.
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return nil, fmt.Errorf("proxy: listen address %q has no usable port %q", cfg.Addr, port)
	}
	port = strconv.Itoa(number)
	if !isLoopbackName(host) {
		return nil, fmt.Errorf("proxy: listen address %q is not loopback", cfg.Addr)
	}
	if cfg.Tokens == nil {
		return nil, errors.New("proxy: a token source is required")
	}
	client := cfg.Client
	if client == nil {
		client = NewClient()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Server{
		upstream: cfg.Upstream,
		port:     port,
		tokens:   cfg.Tokens,
		rotator:  cfg.Rotator,
		health:   cfg.Health,
		client:   client,
		logger:   logger,
	}, nil
}

// IsLoopbackHost reports whether host is one of the spellings the bind and the
// Host gate accept. The command checks it before binding, so a non-loopback
// address is refused before a socket exists; New checks the final address again
// because a bind on port 0 has no port until the kernel picks one.
func IsLoopbackHost(host string) bool {
	return isLoopbackName(host)
}

// isLoopbackName accepts exactly the spellings the docs advertise, for the bind
// and for the Host header alike. A wildcard bind serves the credential to the
// local network, and 127.0.0.0/8 is larger than the one address the Host gate
// will answer to: a daemon on 127.0.0.2 would accept no request at all. Failing
// at startup is better than serving nothing.
func isLoopbackName(host string) bool {
	switch normalizeHost(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// NewDrillClient is NewClient without the environment proxy. A drill's portal is
// on this machine, and Go's proxy selector does not exempt every local spelling
// the drill accepts, so an exported proxy would receive the bearer token. The
// command passes this client when --drill is on.
func NewDrillClient() *http.Client {
	c := NewClient()
	tr := c.Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	c.Transport = tr
	return c
}

// NewClient is the upstream client: bounded connect, no read deadline, no
// redirects, a small idle pool, and no automatic decompression. A redirect is
// either a portal change or something in the middle; following it would take
// the bearer token to an address nobody chose. The read deadline is absent on
// purpose: a completion may take minutes to produce its first byte, and a
// deadline would turn a slow model into a failed request.
func NewClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 0, // a completion may think for minutes
			DisableCompression:    true,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          8,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// errorPayload is the OpenAI error envelope, because the callers are OpenAI
// SDKs: they render error.message and ignore fields they do not know.
type errorPayload struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// ServeHTTP answers or refuses. The order is the policy: address first, then
// route, then the two browser-fetch headers, then the credential. Nothing that
// fails a gate is ever built into an upstream request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := s.checkHost(r.Host); err != nil {
		s.refuse(w, r, http.StatusForbidden, "host_not_allowed",
			"this proxy answers only to its loopback address and port")
		return
	}
	want, ok := routes[r.URL.Path]
	if !ok || r.Method != want {
		s.refuse(w, r, http.StatusNotFound, "not_found",
			"keryx forwards four OpenAI routes and answers GET /health; see docs/subsystems/proxy.md")
		return
	}
	if err := checkOrigin(r); err != nil {
		s.refuse(w, r, http.StatusForbidden, "origin_not_allowed",
			"Origin must be http and name the same authority as Host")
		return
	}
	if err := checkFetchSite(r); err != nil {
		s.refuse(w, r, http.StatusForbidden, "fetch_site_not_allowed",
			"Sec-Fetch-Site must be none or same-origin")
		return
	}
	body, status, code, err := readBody(w, r)
	if err != nil {
		s.refuse(w, r, status, code, err.Error())
		return
	}
	// /health is answered from the injected disk-only checker after the same
	// Host, route, Origin, Sec-Fetch-Site and body gates as every other route.
	// It never reads the token source, calls the rotator or reaches upstream.
	if r.URL.Path == "/health" {
		s.serveHealth(w, r)
		return
	}
	token, err := s.tokens.AccessToken(r.Context())
	if err != nil || token.Value == "" {
		if r.Context().Err() != nil {
			return
		}
		s.logf("%s %s -> 503 credential: %v", r.Method, r.URL.Path, err)
		s.refuse(w, r, http.StatusServiceUnavailable, "credential_unavailable",
			"keryx has no usable access token; the daemon log names the state, and docs/runbook/login.md says what to do")
		return
	}
	s.forward(w, r, body, token)
}

// forward sends one request upstream and returns the answer.
//
// The request is not retried here: a POST whose body may already have been read
// by the model is not idempotent, and the one retry the plan allows is the 401
// whose token a peer has already rotated, which needs the token's identity to
// decide. That path is separate.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, body []byte, token Token) {
	upstream, err := s.upstreamRequest(r, body, token.Value)
	if err != nil {
		s.logf("%s %s -> 502 build: %v", r.Method, r.URL.Path, err)
		s.refuse(w, r, http.StatusBadGateway, "upstream_unavailable", "keryx could not build the upstream request")
		return
	}
	resp, err := s.client.Do(upstream)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		s.logf("%s %s -> 502 upstream: %v", r.Method, r.URL.Path, consequence(err))
		s.refuse(w, r, http.StatusBadGateway, "upstream_unavailable", "the portal could not be reached")
		return
	}
	// A 401 is the one answer worth sending twice. The portal rejected the
	// token before doing any work, so the request was not executed; another
	// process may already have rotated the credential. At most one retry, and
	// the credential decides whether the failed token is stale.
	if resp.StatusCode == http.StatusUnauthorized && s.rotator != nil {
		next := s.retry401(w, r, body, token, resp)
		if next == nil {
			return // the answer was already written, or the client is gone
		}
		resp = next
	}
	defer resp.Body.Close()

	filteredResponse(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	// An event stream is copied as it arrives, because a completion that pauses
	// between tokens must not wait for a buffer to fill. Every other answer is a
	// document and is copied whole. The shim lives in the streaming path only:
	// appending a frame to JSON would corrupt it.
	var n int64
	var copyErr error
	if resp.StatusCode == http.StatusOK && isEventStream(resp.Header) {
		n, copyErr = s.stream(w, resp)
	} else {
		n, copyErr = io.Copy(w, resp.Body)
	}
	if copyErr != nil {
		s.logf("%s %s -> %d, body cut after %d bytes: %v", r.Method, r.URL.Path, resp.StatusCode, n, copyErr)
		// The status is already on the wire, so the truncation cannot be told to
		// the client in a header. Returning here would let the HTTP server finish
		// the chunked framing normally, and an SDK would see a clean end-of-body
		// for half a completion. ErrAbortHandler closes the connection without
		// the terminating chunk, which is the only honest signal left.
		panic(http.ErrAbortHandler)
	}
	s.logf("%s %s -> %d, %d bytes", r.Method, r.URL.Path, resp.StatusCode, n)
}

// retry401 asks the credential for a token newer than the one the portal
// refused, and sends the same request once more if it gets one. A refresh that
// fails, or returns the same token, leaves the portal's 401 untouched: the
// client learns the truth and a human runs `keryx login`.
func (s *Server) retry401(w http.ResponseWriter, r *http.Request, body []byte, failed Token, first *http.Response) *http.Response {
	next, err := s.rotator.Refresh(r.Context(), failed)
	if err != nil {
		if r.Context().Err() != nil {
			// The client is gone, so the refused answer is nobody's. This
			// return precedes forward's defer, and an unclosed body holds its
			// upstream connection for the process's lifetime.
			first.Body.Close()
			return nil
		}
		s.logf("%s %s -> 401, refresh: %v", r.Method, r.URL.Path, err)
		return first
	}
	// A bearer token cannot carry surrounding whitespace, so a difference
	// that is only whitespace is no difference: retrying would send the same
	// value on the wire and spend a request on an answer already known.
	next.Value = strings.TrimSpace(next.Value)
	if next.Value == "" || next.Value == failed.Value {
		s.logf("%s %s -> 401, the credential has no newer token", r.Method, r.URL.Path)
		return first
	}
	// A rotator must only answer with the chain the failed token came from.
	// Check it here as well: when the identity was known on both sides, a
	// mismatch is a different login and the refused answer goes back untouched.
	if failed.Chain != "" && next.Chain != failed.Chain {
		s.logf("%s %s -> 401, the credential chain changed; not retrying under another login", r.Method, r.URL.Path)
		return first
	}
	// The first answer's body is the portal's explanation of a 401 that no
	// longer applies, and the retried answer is what the client gets. Close it
	// without draining: a LimitReader bounds bytes, not time, and a portal that
	// sends 401 headers then stalls its body would hang the retry before it is
	// sent. The upstream client has no read deadline on purpose, so the only
	// safe disposal is the one that cannot read. The cost is one connection not
	// reused on a path that should be rare.
	first.Body.Close()

	req, err := s.upstreamRequest(r, body, next.Value)
	if err != nil {
		s.logf("%s %s -> 502 build after refresh: %v", r.Method, r.URL.Path, err)
		s.refuse(w, r, http.StatusBadGateway, "upstream_unavailable", "keryx could not build the upstream request")
		return nil
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if r.Context().Err() != nil {
			return nil
		}
		s.logf("%s %s -> 502 after refresh: %v", r.Method, r.URL.Path, consequence(err))
		s.refuse(w, r, http.StatusBadGateway, "upstream_unavailable", "the portal could not be reached")
		return nil
	}
	s.logf("%s %s -> 401, retried once with a rotated token", r.Method, r.URL.Path)
	return resp
}

// upstreamRequest builds the message that leaves this process. The client's
// authority, connection, and credential do not travel with it.
func (s *Server) upstreamRequest(r *http.Request, body []byte, token string) (*http.Request, error) {
	u := *s.upstream
	// Join the escaped forms as well as the decoded ones. Updating only Path
	// leaves RawPath stale; reading it back after Path changes is too late,
	// because RawPath is only consulted while it still decodes to Path. The
	// escaped prefix the operator configured (`/tenant%2Fname`) collapses to a
	// different path if either half is computed after the join.
	escapedPrefix := strings.TrimSuffix(u.EscapedPath(), "/")
	u.Path = strings.TrimSuffix(u.Path, "/") + r.URL.Path
	u.RawPath = escapedPrefix + r.URL.EscapedPath()
	u.RawQuery = r.URL.RawQuery
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// A rewindable body plus an Idempotency-Key header makes Go's transport
	// replay a POST on a reused HTTP/1 connection after a failure it cannot tell
	// apart from "nothing was sent". The first attempt may have reached the
	// portal, and a completion is not free to run twice. The one retry this
	// proxy allows is the 401 whose token already rotated, and it rebuilds the
	// body itself.
	req.GetBody = nil
	forwardedRequest(req.Header, r.Header)
	req.Header.Set("Authorization", "Bearer "+token)
	return req, nil
}

// readBody buffers the request, which the 401 path needs in order to send the
// same bytes a second time. The cap is enforced against the declared length as
// well as the read, so a chunked body cannot grow past it unnoticed.
func readBody(w http.ResponseWriter, r *http.Request) (body []byte, status int, code string, err error) {
	if r.ContentLength > maxBody {
		return nil, http.StatusRequestEntityTooLarge, "request_too_large",
			fmt.Errorf("the body is larger than %d bytes", maxBody)
	}
	if r.Body == nil {
		return nil, 0, "", nil
	}
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, http.StatusRequestEntityTooLarge, "request_too_large",
				fmt.Errorf("the body is larger than %d bytes", maxBody)
		}
		// A body cut mid-read is not the client's request being too large: it is
		// a broken upload, and the code says which.
		return nil, http.StatusBadRequest, "request_unreadable", errors.New("the request body could not be read")
	}
	return body, 0, "", nil
}

// refuse writes the local answer. The code is a fixed string rather than the
// error text so an operator can grep it and a client cannot mistake a policy
// refusal for an upstream failure.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	var payload errorPayload
	payload.Error.Type = code
	payload.Error.Message = message
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		s.logf("%s %s -> %d, %s: %v", r.Method, r.URL.Path, status, code, err)
		return
	}
	s.logf("%s %s -> %d, %s", r.Method, r.URL.Path, status, code)
}

func (s *Server) logf(format string, args ...any) {
	s.logger.Printf(format, args...)
}

// consequence unwraps a transport error to the failure itself. The url.Error
// around it prints the request URL, query included, and a query is caller text
// that may carry a key; the cause identifies the failure without it.
func consequence(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}
