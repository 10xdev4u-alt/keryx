package cred

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// devicePortal is the two endpoints a login talks to, with the switches a test
// needs: how many pending polls, a denial, an expired code, and a burst of 5xx
// before the portal recovers.
type devicePortal struct {
	mu        sync.Mutex
	codeReqs  int
	polls     int
	pending   int
	deny      bool
	expired   bool
	failFirst int
	access    string
	refresh   string
}

func newDevicePortal(t *testing.T) (*devicePortal, *httptest.Server) {
	t.Helper()
	p := &devicePortal{access: jwtWithExp(time.Now().Add(time.Hour)), refresh: "refresh-1"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/oauth/device/code":
			p.serveCode(w, r)
		case "/api/oauth/token":
			p.servePoll(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return p, srv
}

func (p *devicePortal) serveCode(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.codeReqs++
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"device_code":               "device-1",
		"user_code":                 "USER-1",
		"verification_uri":          "https://portal.invalid/device",
		"verification_uri_complete": "https://portal.invalid/device?code=USER-1",
		"expires_in":                60,
		"interval":                  1,
	})
}

func (p *devicePortal) servePoll(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if got := r.PostForm.Get("grant_type"); got != DeviceGrantType {
		portalError(w, http.StatusBadRequest, "invalid_request", "grant_type = "+got)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.polls++
	switch {
	case p.failFirst > 0:
		p.failFirst--
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "<html>no</html>")
	case p.deny:
		portalError(w, http.StatusBadRequest, "access_denied", "refused")
	case p.expired:
		portalError(w, http.StatusBadRequest, "expired_token", "too late")
	case p.polls <= p.pending:
		portalError(w, http.StatusBadRequest, "authorization_pending", "not yet")
	default:
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","scope":"inference:invoke","expires_in":3600}`,
			p.access, p.refresh)
	}
}

func portalError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":%q,"error_description":%q}`, code, description)
}

func (p *devicePortal) counts() (codeReqs, polls int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.codeReqs, p.polls
}

func TestDeviceFlowPollsThroughPendingUntilApproved(t *testing.T) {
	portal, srv := newDevicePortal(t)
	portal.pending = 1

	flow := &DeviceFlow{PortalURL: srv.URL}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	code, err := flow.RequestCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if code.UserCode != "USER-1" || code.Interval != time.Second {
		t.Fatalf("code = %+v, want USER-1 and a one-second interval", code)
	}

	got, err := flow.Poll(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != portal.access || got.RefreshToken != "refresh-1" {
		t.Fatalf("credential = %+v, want the portal's pair", got)
	}
	if reqs, polls := portal.counts(); reqs != 1 || polls != 2 {
		t.Fatalf("code requests = %d, polls = %d; want 1 and 2 (one pending, one grant)", reqs, polls)
	}
}

func TestDeviceFlowRefusesADenial(t *testing.T) {
	portal, srv := newDevicePortal(t)
	portal.deny = true
	flow := &DeviceFlow{PortalURL: srv.URL}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code, err := flow.RequestCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Poll(ctx, code); !errors.Is(err, ErrDeviceDenied) {
		t.Fatalf("err = %v, want ErrDeviceDenied", err)
	}
}

func TestDeviceFlowRefusesAnExpiredCode(t *testing.T) {
	portal, srv := newDevicePortal(t)
	portal.expired = true
	flow := &DeviceFlow{PortalURL: srv.URL}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code, err := flow.RequestCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Poll(ctx, code); !errors.Is(err, ErrDeviceExpired) {
		t.Fatalf("err = %v, want ErrDeviceExpired", err)
	}
}

func TestDeviceFlowRetriesAServerErrorWithoutLosingTheWait(t *testing.T) {
	portal, srv := newDevicePortal(t)
	portal.failFirst = 1
	flow := &DeviceFlow{PortalURL: srv.URL}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	code, err := flow.RequestCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := flow.Poll(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != portal.access {
		t.Fatalf("access token = %q, want the portal's", got.AccessToken)
	}
	if _, polls := portal.counts(); polls != 2 {
		t.Fatalf("polls = %d, want 2: the 500 is retried, not fatal", polls)
	}
}

func TestDeviceFlowGivesUpAtTheContextDeadline(t *testing.T) {
	portal, srv := newDevicePortal(t)
	portal.pending = 100 // never approved
	flow := &DeviceFlow{PortalURL: srv.URL}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	code, err := flow.RequestCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Poll(ctx, code); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the context deadline: a login must end", err)
	}
}

// TestDeviceFlowRefusesALocalPeerWhenTheCommandAsked is the other half of the
// command's URL check: the check sees a spelling, this sees the resolved
// address. The loopback server the other tests use is exactly what it refuses.
func TestDeviceFlowRefusesALocalPeerWhenTheCommandAsked(t *testing.T) {
	_, srv := newDevicePortal(t)
	flow := &DeviceFlow{PortalURL: srv.URL, RefuseLocalPeer: true}

	if _, err := flow.RequestCode(context.Background()); !errors.Is(err, ErrLocalPeer) {
		t.Fatalf("err = %v, want ErrLocalPeer: a loopback portal is what --drill is for", err)
	}

	// The poll's transport branch retries anything it does not know. This one it
	// must not: every attempt fails the same way, and the deadline would turn a
	// refused connection into "not approved".
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := flow.Poll(ctx, DeviceCode{DeviceCode: "device-1", ExpiresIn: time.Minute, Interval: time.Millisecond})
	if !errors.Is(err, ErrLocalPeer) {
		t.Fatalf("poll err = %v, want ErrLocalPeer (a retry ends at the context deadline)", err)
	}
}

func TestDeviceFlowRefusesACodeRequestThePortalRejects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		portalError(w, http.StatusBadRequest, "invalid_client", "unknown client_id")
	}))
	defer srv.Close()
	flow := &DeviceFlow{PortalURL: srv.URL}
	if _, err := flow.RequestCode(context.Background()); err == nil {
		t.Fatal("a rejected code request was accepted")
	}
}

func TestDeviceFlowRefusesAnIncompleteCodeAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"device_code":"d","user_code":"","verification_uri":""}`)
	}))
	defer srv.Close()
	flow := &DeviceFlow{PortalURL: srv.URL}
	if _, err := flow.RequestCode(context.Background()); err == nil {
		t.Fatal("an answer with no user code was accepted")
	}
}

func TestClassifyPoll(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   error
	}{
		{400, `{"error":"authorization_pending"}`, errPollPending},
		{400, `{"error":"slow_down"}`, errPollSlowDown},
		{400, `{"error":"access_denied"}`, ErrDeviceDenied},
		{400, `{"error":"expired_token"}`, ErrDeviceExpired},
		{400, `{"error":"invalid_grant"}`, ErrDeviceExpired},
	}
	for _, c := range cases {
		got, ok := classifyPoll(c.status, []byte(c.body))
		if !errors.Is(got, c.want) {
			t.Errorf("classifyPoll(%s) = %v, want %v", c.body, got, c.want)
		}
		if ok != true {
			t.Errorf("classifyPoll(%s) reported the body unclassified", c.body)
		}
	}
	got, ok := classifyPoll(503, []byte("<html>"))
	if ok {
		t.Fatal("an HTML 503 was reported as a classified portal error")
	}
	var devErr *DeviceError
	if !errors.As(got, &devErr) || devErr.Status != 503 {
		t.Fatalf("err = %v, want a DeviceError carrying 503", got)
	}
}

// TestDeviceFlowDoesNotFollowARedirect: a 307 or 308 keeps the body, so
// following one would resend the device code — and any later POST — to a host
// nobody chose. The URL check covers the portal, not a later hop.
func TestDeviceFlowDoesNotFollowARedirect(t *testing.T) {
	var hits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	flow := &DeviceFlow{PortalURL: redirector.URL}
	if _, err := flow.RequestCode(context.Background()); err == nil {
		t.Fatal("a redirected code request was accepted")
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("the redirect target received %d request(s): the device code was resent to a host nobody chose", got)
	}
}
