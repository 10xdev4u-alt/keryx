package drill

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// body reads and closes a response, so a failing assertion never leaks a
// connection into the next case.
func body(t *testing.T, resp *http.Response, err error) (int, string) {
	t.Helper()
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, string(b)
}

// post refreshes and drains the answer. Go will not spread a two-value call
// into a call that has other arguments, so the wrapper stays.
func post(t *testing.T, p *Server, token string) (int, string) {
	t.Helper()
	resp, err := p.Refresh(context.Background(), token)
	return body(t, resp, err)
}

func TestRotateAdvancesTheChain(t *testing.T) {
	p := New()
	defer p.Close()

	startAccess, startRefresh := p.Tokens()
	if _, ok := strings.CutPrefix(startAccess, "drill-access-"); !ok {
		t.Fatalf("access = %q, want the seeded drill token", startAccess)
	}

	refresh := startRefresh
	for i := range 3 {
		status, b := post(t, p, refresh)
		if status != http.StatusOK {
			t.Fatalf("post %d: status = %d body = %s, want 200", i+1, status, b)
		}
		_, next := p.Tokens()
		if next == refresh {
			t.Fatalf("post %d: refresh token did not rotate", i+1)
		}
		if !strings.Contains(b, next) {
			t.Fatalf("post %d: answer does not carry the new token: %s", i+1, b)
		}
		refresh = next
	}
	if got := p.Posts(); got != 3 {
		t.Fatalf("posts = %d, want 3", got)
	}
	if p.Revoked() {
		t.Fatal("three honest rotations revoked the chain")
	}
}

func TestReuseIsRejectedAndRevokesTheChain(t *testing.T) {
	p := New()
	defer p.Close()
	_, first := p.Tokens()

	if status, b := post(t, p, first); status != http.StatusOK {
		t.Fatalf("first post: status = %d body = %s", status, b)
	}
	_, second := p.Tokens()

	status, b := post(t, p, first)
	if status != http.StatusBadRequest || !strings.Contains(b, "refresh_token_reused") {
		t.Fatalf("reuse: status = %d body = %s, want 400 refresh_token_reused", status, b)
	}
	if !p.Revoked() {
		t.Fatal("reuse did not mark the chain revoked")
	}

	// The current token is dead too: revocation is the whole chain, which is
	// why a second POST is fatal rather than merely wasteful.
	status, b = post(t, p, second)
	if status != http.StatusBadRequest || !strings.Contains(b, "refresh_token_reused") {
		t.Fatalf("current token after revoke: status = %d body = %s, want 400", status, b)
	}
	if got := p.Posts(); got != 3 {
		t.Fatalf("posts = %d, want 3", got)
	}
}

func TestAnswersDoNotRotate(t *testing.T) {
	cases := map[string]struct {
		mode       Mode
		status     int
		edgeHeader bool
	}{
		"500":     {Answer500, http.StatusInternalServerError, false},
		"428":     {Answer428, http.StatusPreconditionRequired, false},
		"edge403": {Edge403, http.StatusForbidden, true},
		"deny403": {Deny403, http.StatusForbidden, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := New()
			defer p.Close()
			_, refresh := p.Tokens()
			p.SetMode(tc.mode)

			resp, err := p.Refresh(context.Background(), refresh)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if got := resp.Header.Get("x-vercel-mitigated") != ""; got != tc.edgeHeader {
				t.Fatalf("edge header = %v, want %v", got, tc.edgeHeader)
			}
			resp.Body.Close()

			// No rotation: a refusal the client can retry must leave the token
			// usable, or every retry would be a reuse.
			if got, _ := p.Tokens(); got == "" {
				t.Fatal("tokens cleared by a refusal")
			}
			_, after := p.Tokens()
			if after != refresh {
				t.Fatalf("refresh token rotated on a %d", tc.status)
			}
			p.SetMode(Rotate)
			if status, b := post(t, p, refresh); status != http.StatusOK {
				t.Fatalf("retry after refusal: status = %d body = %s, want 200", status, b)
			}
		})
	}
}

func TestHangAfterRotateConsumesTheToken(t *testing.T) {
	p := New()
	defer p.Close()
	_, first := p.Tokens()
	p.SetMode(HangAfterRotate)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := p.Refresh(ctx, first); err == nil {
		t.Fatal("expected the request to time out")
	}

	_, now := p.Tokens()
	if now == first {
		t.Fatal("the hang did not consume the token; the drill would prove nothing")
	}
	if got := p.Posts(); got != 1 {
		t.Fatalf("posts = %d, want 1", got)
	}

	// And the old token is gone, so a client that retries has been fooled into
	// a reuse: this is the case that makes the journal necessary.
	p.SetMode(Rotate)
	status, b := post(t, p, first)
	if status != http.StatusBadRequest || !strings.Contains(b, "refresh_token_reused") {
		t.Fatalf("retry after hang: status = %d body = %s, want a reuse rejection", status, b)
	}
}

func TestHangReleases(t *testing.T) {
	p := New()
	defer p.Close()
	_, first := p.Tokens()
	p.SetMode(HangAfterRotate)

	done := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if resp, err := p.Refresh(ctx, first); err == nil {
			resp.Body.Close()
		}
		close(done)
	}()

	deadline := time.After(2 * time.Second)
	for {
		if _, now := p.Tokens(); now != first {
			break
		}
		select {
		case <-deadline:
			t.Fatal("handler never consumed the token")
		case <-time.After(5 * time.Millisecond):
		}
	}
	p.Release()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ReleaseHang did not unblock the handler")
	}
}

func TestHeaderIsTheOnlyPlaceTheTokenIsRead(t *testing.T) {
	p := New()
	defer p.Close()
	_, refresh := p.Tokens()

	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"hermes-cli"}, "refresh_token": {refresh}}
	resp, err := http.PostForm(p.URL()+"/api/oauth/token", form)
	status, b := body(t, resp, err)
	if status != http.StatusBadRequest || !strings.Contains(b, "x-nous-refresh-token") {
		t.Fatalf("body-only token: status = %d body = %s, want 400 naming the header", status, b)
	}
	if _, now := p.Tokens(); now != refresh {
		t.Fatal("a rejected request rotated the token")
	}
}

func TestContractIsCheckedBeforeTheToken(t *testing.T) {
	p := New()
	defer p.Close()
	_, refresh := p.Tokens()

	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"hermes-cli"}}
	req, err := http.NewRequest(http.MethodPost, p.URL()+"/api/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("x-nous-refresh-token", refresh)
	resp, err := http.DefaultClient.Do(req)
	status, b := body(t, resp, err)
	if status != http.StatusBadRequest || !strings.Contains(b, "grant_type") {
		t.Fatalf("wrong grant: status = %d body = %s, want 400 about grant_type", status, b)
	}
}
