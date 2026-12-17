// The device half of a login: RFC 8628's two requests, and nothing about how the
// human sees them.
//
// A device flow is a login with no callback URL, which is why it is the only
// login this program can do: there is no port to open, no redirect to register,
// and no browser required on the machine holding the credential. The portal
// mints a short code, a human approves it in any browser, and the poll that was
// already running turns into tokens.
//
// The poll is the only place in a login that can spend anything, and it can
// spend nothing: a pending answer means the human has not approved yet, so the
// request is repeated at the interval the portal asked for. Every terminal answer
// becomes ErrDeviceExpired or ErrDeviceDenied, which are a human decision (exit
// 2), never a retry.
package cred

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DeviceClientID is the client the portal knows. The refresh flow uses the
	// same one; a login with a different id mints a credential no other path
	// here can renew.
	DeviceClientID = "hermes-cli"
	// DeviceGrantType is RFC 8628's grant for the poll.
	DeviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

	deviceCodePath = "/api/oauth/device/code"
	tokenPath      = "/api/oauth/token"
)

var (
	// ErrDeviceExpired means the code is no longer valid: the human waited past
	// expires_in, or the portal said invalid_grant. Nothing was minted.
	ErrDeviceExpired = errors.New("the login code expired before it was approved")
	// ErrDeviceDenied means the human refused the approval.
	ErrDeviceDenied = errors.New("the login was denied at the portal")
)

// DeviceCode is what the portal hands out for one login attempt. The two URIs
// are both printed: the short one and the code for a human reading it out loud,
// and the complete one for a terminal that can open a browser.
type DeviceCode struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresIn               time.Duration
	Interval                time.Duration
}

// DeviceError is a terminal answer this file has no more specific sentinel for,
// such as an unknown grant_type or a 403 from an edge. It carries the code, not
// the body: a portal error body can be an HTML page.
type DeviceError struct {
	Status      int
	Code        string
	Description string
}

func (e *DeviceError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("portal answered %d %s: %s", e.Status, e.Code, e.Description)
	}
	return fmt.Sprintf("portal answered %d %s", e.Status, e.Code)
}

// ErrLocalPeer means the login was about to connect to an address that is not
// on the public internet: loopback, the unspecified address, a private range, or
// a link-local one. The command refuses a loopback spelling it can see; only the
// dial knows what a name resolved to, and "127.1", "0x7f.1" and a hosts entry
// all reach this machine without spelling it that way.
var ErrLocalPeer = errors.New("the connection would go to a local or private address")

// DeviceFlow is the two-request client. PortalURL is the base, so the same code
// runs against the stub: the production default is set in the command, not here,
// because this package must not know the live host's name.
type DeviceFlow struct {
	PortalURL string
	Client    *http.Client
	// RefuseLocalPeer makes every dial check the address it resolved to. It is
	// for a login against an overridden portal, never for --drill: a drill is a
	// loopback stub by design.
	RefuseLocalPeer bool
	// Drill uses the no-proxy portal client. A drill's stub is on this machine,
	// and the environment proxy does not exempt every local spelling.
	Drill bool
}

func (d *DeviceFlow) client() *http.Client {
	if d.Client != nil {
		return d.Client
	}
	// A login waits on a human, not on the network: one request must not hang
	// forever, but the poll's own deadline is the caller's context.
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if d.Drill {
		// The stub is here; a proxy is never the right hop for it.
		transport = NewDrillClient().Transport.(*http.Transport)
	} else if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	if d.RefuseLocalPeer {
		dialer := &net.Dialer{Timeout: 30 * time.Second, Control: refuseLocalPeer}
		transport.DialContext = dialer.DialContext
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// A redirect on a login is either a portal change or something in
			// the middle. A 307 to http:// would resend the device code in
			// cleartext, so no hop is followed.
			return http.ErrUseLastResponse
		},
	}
}

// refuseLocalPeer is a net.Dialer.Control, so it runs after resolution and
// before the connection: it sees the address a DNS answer produced, not the
// spelling in the URL. Behind an HTTPS proxy it sees the proxy's address, which
// is the connection this process actually makes.
func refuseLocalPeer(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrLocalPeer, address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%w: %s did not resolve to an IP address", ErrLocalPeer, address)
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return fmt.Errorf("%w: it resolved to %s", ErrLocalPeer, ip)
	}
	return nil
}

// RequestCode asks for one device code and scope.
func (d *DeviceFlow) RequestCode(ctx context.Context) (DeviceCode, error) {
	base := strings.TrimRight(d.PortalURL, "/")
	if base == "" {
		return DeviceCode{}, errors.New("cred: no portal URL")
	}
	form := url.Values{
		"client_id": {DeviceClientID},
		"scope":     {LoginScope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+deviceCodePath, strings.NewReader(form.Encode()))
	if err != nil {
		return DeviceCode{}, fmt.Errorf("build device-code request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := d.client().Do(req)
	if err != nil {
		return DeviceCode{}, fmt.Errorf("request a device code: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return DeviceCode{}, fmt.Errorf("read the device-code answer: %w", err)
	}
	if err := parsePortalError(resp.StatusCode, body); err != nil {
		return DeviceCode{}, err
	}

	var raw struct {
		DeviceCode              string          `json:"device_code"`
		UserCode                string          `json:"user_code"`
		VerificationURI         string          `json:"verification_uri"`
		VerificationURIComplete string          `json:"verification_uri_complete"`
		ExpiresIn               json.RawMessage `json:"expires_in"`
		Interval                json.RawMessage `json:"interval"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return DeviceCode{}, fmt.Errorf("the device-code answer is not JSON: %w", err)
	}
	if raw.DeviceCode == "" || raw.UserCode == "" || raw.VerificationURI == "" {
		return DeviceCode{}, fmt.Errorf("the device-code answer is missing device_code, user_code or verification_uri")
	}
	code := DeviceCode{
		DeviceCode:              raw.DeviceCode,
		UserCode:                raw.UserCode,
		VerificationURI:         raw.VerificationURI,
		VerificationURIComplete: raw.VerificationURIComplete,
		ExpiresIn:               secondsField(raw.ExpiresIn, 900),
		Interval:                secondsField(raw.Interval, 5),
	}
	// RFC 8628's floor: a portal that says "poll every 0 seconds" would turn the
	// poll into a loop against a rate-limited service.
	if code.Interval < time.Second {
		code.Interval = time.Second
	}
	return code, nil
}

// Poll waits for approval and returns the credential to store.
//
// It sleeps one interval before the first request, as RFC 8628 says: the human
// has not seen the code yet, so an immediate poll is a guaranteed request that
// can only be wasted. authorization_pending repeats; slow_down adds five seconds
// as the RFC requires; a 5xx or a transport error is retried with a growing
// delay, because the portal was not asked a question it could answer.
func (d *DeviceFlow) Poll(ctx context.Context, code DeviceCode) (Credential, error) {
	base := strings.TrimRight(d.PortalURL, "/")
	if base == "" {
		return Credential{}, errors.New("cred: no portal URL")
	}
	poll := d.client()

	deadline := time.Now().Add(code.ExpiresIn)
	if code.ExpiresIn <= 0 {
		deadline = time.Now().Add(15 * time.Minute)
	}
	interval := code.Interval
	backoff := 2 * time.Second

	for {
		if err := sleepCtx(ctx, interval); err != nil {
			return Credential{}, err
		}
		if time.Now().After(deadline) {
			return Credential{}, ErrDeviceExpired
		}

		form := url.Values{
			"grant_type":  {DeviceGrantType},
			"client_id":   {DeviceClientID},
			"device_code": {code.DeviceCode},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+tokenPath, strings.NewReader(form.Encode()))
		if err != nil {
			return Credential{}, fmt.Errorf("build the login poll: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")

		resp, err := poll.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return Credential{}, ctx.Err()
			}
			if errors.Is(err, ErrLocalPeer) {
				// Every retry would fail the same way, and waiting out the
				// deadline would report "not approved" for a connection that was
				// refused. This is a misuse answer, not a request to sit here.
				return Credential{}, err
			}
			// The request never got an answer. Retrying spends nothing: the
			// device code is only consumed by a successful grant.
			if err := sleepCtx(ctx, backoff); err != nil {
				return Credential{}, err
			}
			backoff = grow(backoff)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if readErr != nil {
			if err := sleepCtx(ctx, backoff); err != nil {
				return Credential{}, err
			}
			backoff = grow(backoff)
			continue
		}

		if resp.StatusCode == http.StatusOK {
			return ParseLoginGrant(body, time.Now())
		}

		portalErr, _ := classifyPoll(resp.StatusCode, body)
		switch {
		case errors.Is(portalErr, errPollPending):
			// Not an error: the human has not approved yet.
			backoff = 2 * time.Second
		case errors.Is(portalErr, errPollSlowDown):
			interval += 5 * time.Second
			backoff = 2 * time.Second
		case errors.Is(portalErr, ErrDeviceExpired), errors.Is(portalErr, ErrDeviceDenied):
			return Credential{}, portalErr
		case resp.StatusCode >= 500:
			if err := sleepCtx(ctx, backoff); err != nil {
				return Credential{}, err
			}
			backoff = grow(backoff)
		default:
			return Credential{}, portalErr
		}
	}
}

// errPollPending and errPollSlowDown are control flow, not outcomes: they end a
// single request and never leave Poll.
var (
	errPollPending  = errors.New("authorization pending")
	errPollSlowDown = errors.New("poll slower")
)

// classifyPoll maps an error answer to control flow, a sentinel, or a
// DeviceError. classified is false only when the body was not the portal's JSON
// error shape, which makes the status the best description available.
func classifyPoll(status int, body []byte) (error, bool) {
	var answer struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || answer.Error == "" {
		return &DeviceError{Status: status}, false
	}
	switch answer.Error {
	case "authorization_pending":
		return errPollPending, true
	case "slow_down":
		return errPollSlowDown, true
	case "expired_token", "invalid_grant":
		return fmt.Errorf("%w (%s)", ErrDeviceExpired, answer.Description), true
	case "access_denied":
		return fmt.Errorf("%w (%s)", ErrDeviceDenied, answer.Description), true
	default:
		return &DeviceError{Status: status, Code: answer.Error, Description: answer.Description}, true
	}
}

// parsePortalError turns a non-200 device-code answer into an error. The device
// code request is not a poll: there is no pending state, so every refusal is
// terminal.
func parsePortalError(status int, body []byte) error {
	if status == http.StatusOK {
		return nil
	}
	err, _ := classifyPoll(status, body)
	return err
}

func secondsField(raw json.RawMessage, fallback int) time.Duration {
	if len(raw) == 0 {
		return time.Duration(fallback) * time.Second
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	// The portal has sent numbers as strings before; expires_in is not a place
	// to lose a valid answer to a type.
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if v, err := strconv.ParseFloat(s, 64); err == nil && v > 0 {
			return time.Duration(v) * time.Second
		}
	}
	return time.Duration(fallback) * time.Second
}

func grow(d time.Duration) time.Duration {
	d *= 2
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
