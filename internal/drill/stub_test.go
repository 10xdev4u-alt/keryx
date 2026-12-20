package drill

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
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
	resp, err := p.Refresh(ctx, first)
	if err == nil {
		resp.Body.Close()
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

// TestStateIsTheAssertionSurface: the drills read this JSON, so its keys are a
// contract. Renaming one must fail here rather than silently make every drill
// assert on nothing.
func TestStateIsTheAssertionSurface(t *testing.T) {
	s := New()
	defer s.Close()
	_, refresh := s.Tokens()
	if status, b := post(t, s, refresh); status != http.StatusOK {
		t.Fatalf("post: status = %d body = %s", status, b)
	}

	resp, err := http.Get(s.URL() + "/drill/state")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"posts", "upstream", "mode", "access_fp", "refresh_fp", "revoked"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("state is missing %q: %v", key, raw)
		}
	}
	access, now := s.Tokens()
	if raw["access_fp"] != cred.Fingerprint(access) || raw["refresh_fp"] != cred.Fingerprint(now) {
		t.Fatalf("state = %v, want the fingerprints of the current pair", raw)
	}
	if raw["posts"] != float64(1) || raw["revoked"] != false || raw["upstream"] != float64(0) {
		t.Fatalf("state = %v, want one post, no upstream request and an unburnt chain", raw)
	}
}

// TestStubAnswersInferenceForTheCurrentAccessToken is the serve drill's
// upstream half: one loopback stub answers both the portal and the inference
// routes, and only the access token it currently holds is accepted. A stale
// bearer gets the 401 that drives the proxy into a refresh at the same stub.
func TestStubAnswersInferenceForTheCurrentAccessToken(t *testing.T) {
	s := New()
	defer s.Close()
	access, refresh := s.Tokens()

	get := func(token, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, s.URL()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		return body(t, resp, err)
	}
	postInference := func(token, path, payload string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, s.URL()+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		return body(t, resp, err)
	}

	if status, b := get(access, "/v1/models"); status != http.StatusOK || !strings.Contains(b, "drill-model") {
		t.Fatalf("current access on /v1/models: status = %d body = %s, want 200 with the drill model", status, b)
	}
	if status, b := get("stale-access", "/v1/models"); status != http.StatusUnauthorized || !strings.Contains(b, "invalid access token") {
		t.Fatalf("stale access on /v1/models: status = %d body = %s, want 401", status, b)
	}
	if status, b := postInference(access, "/v1/chat/completions", `{"model":"drill-model"}`); status != http.StatusOK || !strings.Contains(b, "drill-completion") {
		t.Fatalf("current access on /v1/chat/completions: status = %d body = %s, want 200", status, b)
	}
	if got := s.UpstreamRequests(); got != 3 {
		t.Fatalf("upstream requests = %d, want 3", got)
	}
	if got := s.State().Upstream; got != 3 {
		t.Fatalf("state.upstream = %d, want 3", got)
	}
	if got := s.Posts(); got != 0 {
		t.Fatalf("inference requests counted as token POSTs: posts = %d, want 0", got)
	}

	if status, b := post(t, s, refresh); status != http.StatusOK {
		t.Fatalf("refresh: status = %d body = %s", status, b)
	}
	newAccess, _ := s.Tokens()
	if status, _ := get(access, "/v1/models"); status != http.StatusUnauthorized {
		t.Fatalf("spent access after rotation: status = %d, want 401", status)
	}
	if status, b := get(newAccess, "/v1/models"); status != http.StatusOK {
		t.Fatalf("rotated access: status = %d body = %s, want 200", status, b)
	}

	// Reusing the spent refresh token revokes the whole chain; the current
	// access token is refused too, even though the bearer header still matches.
	if status, _ := post(t, s, refresh); status != http.StatusBadRequest {
		t.Fatalf("reuse refresh status = %d, want the stub's 400", status)
	}
	if !s.Revoked() {
		t.Fatal("reuse did not mark the chain revoked")
	}
	if status, b := get(newAccess, "/v1/models"); status != http.StatusUnauthorized {
		t.Fatalf("current access after revocation: status = %d body = %s, want 401", status, b)
	}
}

func TestModeSwitch(t *testing.T) {
	s := New()
	defer s.Close()

	resp, err := http.Get(s.URL() + "/drill/mode?mode=hang")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := s.Mode(); got != HangAfterRotate {
		t.Fatalf("mode = %v, want hang", got)
	}

	resp, err = http.Get(s.URL() + "/drill/mode?mode=nonsense")
	status, b := body(t, resp, err)
	if status != http.StatusBadRequest || !strings.Contains(b, "500after") {
		t.Fatalf("unknown mode: status = %d body = %s, want 400 listing the modes", status, b)
	}
	if got := s.Mode(); got != HangAfterRotate {
		t.Fatalf("an unknown name changed the mode to %v", got)
	}
}

func TestReleaseAbortsRatherThanAnswers(t *testing.T) {
	s := New()
	defer s.Close()
	_, first := s.Tokens()
	s.SetMode(HangAfterRotate)

	done := make(chan struct {
		resp *http.Response
		err  error
	}, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := s.Refresh(ctx, first)
		done <- struct {
			resp *http.Response
			err  error
		}{resp, err}
	}()

	deadline := time.After(2 * time.Second)
	for {
		if _, now := s.Tokens(); now != first {
			break
		}
		select {
		case <-deadline:
			t.Fatal("handler never consumed the token")
		case <-time.After(5 * time.Millisecond):
		}
	}
	s.Release()

	select {
	case got := <-done:
		if got.err == nil {
			code := got.resp.StatusCode
			got.resp.Body.Close()
			t.Fatalf("released hang answered %d, want a broken connection: an empty 200 is a"+
				" portal answer a drill would record", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("release did not unblock the handler")
	}
}

func TestASecondHangParksAgain(t *testing.T) {
	s := New()
	defer s.Close()
	_, first := s.Tokens()
	s.SetMode(HangAfterRotate)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	if _, err := s.Refresh(ctx, first); err == nil {
		t.Fatal("first hang answered")
	}
	cancel()
	s.Release()

	// A drill that runs two crash cycles in one stub process needs the gate
	// re-armed, or the second cycle answers at once. "Not parked" is the finding,
	// so this asserts on the parking, not just on the eventual error.
	_, second := s.Tokens()
	s.SetMode(HangAfterRotate)
	done := make(chan error, 1)
	go func() {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel2()
		resp, err := s.Refresh(ctx2, second)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()
	pollUntil(t, func() bool {
		_, now := s.Tokens()
		return now != second
	}, "the second request never consumed its token")
	select {
	case err := <-done:
		t.Fatalf("the second hang returned at once (err = %v); the gate was not re-armed", err)
	case <-time.After(300 * time.Millisecond):
	}
	s.Release()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a released hang answered")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("release did not unblock the second handler")
	}
}

// pollUntil fails the test rather than hanging one when a condition never holds.
func pollUntil(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}

func Test500AfterRotates(t *testing.T) {
	s := New()
	defer s.Close()
	_, first := s.Tokens()
	s.SetMode(Answer500After)

	status, b := post(t, s, first)
	if status != http.StatusInternalServerError {
		t.Fatalf("status = %d body = %s, want 500", status, b)
	}
	if _, now := s.Tokens(); now == first {
		t.Fatal("500after did not rotate; it is the post-consumption 5xx")
	}
	// And the token it spent is gone, which is what makes a retry fatal.
	s.SetMode(Rotate)
	status, b = post(t, s, first)
	if status != http.StatusBadRequest || !strings.Contains(b, "refresh_token_reused") {
		t.Fatalf("retry after 500after: status = %d body = %s, want a reuse rejection", status, b)
	}
}

func TestWrongClientIsRejected(t *testing.T) {
	s := New()
	defer s.Close()
	_, refresh := s.Tokens()

	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"someone-else"}}
	req, err := http.NewRequest(http.MethodPost, s.URL()+"/api/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("x-nous-refresh-token", refresh)
	resp, err := http.DefaultClient.Do(req)
	status, b := body(t, resp, err)
	if status != http.StatusBadRequest || !strings.Contains(b, "client_id") {
		t.Fatalf("wrong client: status = %d body = %s, want 400 about client_id", status, b)
	}
	if _, now := s.Tokens(); now != refresh {
		t.Fatal("a rejected client rotated the token")
	}
}

func TestUnknownModeFailsAtTheSeam(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("SetMode accepted an out-of-range Mode, which would answer 200 without rotating")
		}
	}()
	NewPortal().SetMode(Mode(42))
}

// TestReArmingDoesNotOrphanAParkedHandler: re-arming hang swaps in a new gate,
// and Release used to close only the new one, so a client parked on the old gate
// stayed parked while /drill/release answered 200.
func TestReArmingDoesNotOrphanAParkedHandler(t *testing.T) {
	s := New()
	defer s.Close()
	_, first := s.Tokens()
	s.SetMode(HangAfterRotate)

	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := s.Refresh(ctx, first)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()
	pollUntil(t, func() bool {
		_, now := s.Tokens()
		return now != first
	}, "the first request never consumed its token")

	s.SetMode(HangAfterRotate) // re-arm while the first request is still parked
	s.Release()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a released hang answered")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("re-arming orphaned the parked handler: Release reported success while the client stayed parked")
	}
}

// TestConcurrentReleaseDoesNotPanic: Release used to read the gate under the
// lock and close it after unlocking, so two callers could both take the default
// branch and the second close panicked inside a handler or a drill goroutine.
//
// 20000 rounds, not 2000: at 2000 the old code was caught in about five runs of
// six, which is a flaky regression test rather than a proof.
func TestConcurrentReleaseDoesNotPanic(t *testing.T) {
	p := NewPortal()
	for round := 0; round < 20000; round++ {
		p.SetMode(HangAfterRotate)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.Release()
			}()
		}
		wg.Wait()
	}
}

func TestASeedCannotBeTheNextRotation(t *testing.T) {
	// A drill seeds from the authority under test. If that token is named like
	// the next generated pair, a stub that does not skip spent names hands back a
	// token this chain already spent, and the drill's second refresh is a reuse.
	s := New()
	defer s.Close()
	s.Seed("drill-access-seed", "drill-refresh-2")

	status, b := post(t, s, "drill-refresh-2")
	if status != http.StatusOK {
		t.Fatalf("post: status = %d body = %s", status, b)
	}
	_, issued := s.Tokens()
	if issued == "drill-refresh-2" {
		t.Fatal("the 200 returned the token it had just spent; the next refresh would be a reuse")
	}
	if status, b := post(t, s, issued); status != http.StatusOK {
		t.Fatalf("second refresh with the issued token: status = %d body = %s, want 200: the issued token must be live", status, b)
	}
}

// deviceGrant walks the RFC 8628 flow against the stub and returns the refresh
// token it minted. Two requests at most beyond the poll loop: the stub's default
// is one authorization_pending answer.
func deviceGrant(t *testing.T, s *Server) string {
	t.Helper()
	resp, err := http.PostForm(s.URL()+"/api/oauth/device/code", url.Values{
		"client_id": {"hermes-cli"},
		"scope":     {"inference:invoke"},
	})
	_, codeBody := body(t, resp, err)
	var code struct {
		DeviceCode string `json:"device_code"`
	}
	if err := json.Unmarshal([]byte(codeBody), &code); err != nil || code.DeviceCode == "" {
		t.Fatalf("device code answer = %q (%v), want a device_code", codeBody, err)
	}

	for i := 0; i < 5; i++ {
		resp, err := http.PostForm(s.URL()+"/api/oauth/token", url.Values{
			"grant_type":  {deviceGrantType},
			"client_id":   {"hermes-cli"},
			"device_code": {code.DeviceCode},
		})
		_, pollBody := body(t, resp, err)
		var tok struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.Unmarshal([]byte(pollBody), &tok); err != nil {
			t.Fatalf("poll answer %q is not JSON: %v", pollBody, err)
		}
		if tok.RefreshToken != "" {
			return tok.RefreshToken
		}
	}
	t.Fatalf("no grant after 5 polls; last answer = %q", "")
	return ""
}

// TestADeviceGrantDoesNotReissueTheSeededToken: a login replaces the chain
// instead of spending it, so minting has to avoid the authority's current token
// as well as the spent ones. A seed named like the next generated pair is the
// case that regressed.
func TestADeviceGrantDoesNotReissueTheSeededToken(t *testing.T) {
	s := New()
	defer s.Close()
	s.Seed("drill-access-seed", "drill-refresh-2")

	refresh := deviceGrant(t, s)
	if refresh == "drill-refresh-2" {
		t.Fatal("the device grant returned the token it replaced; the new chain would be the old one")
	}
	if status, b := post(t, s, refresh); status != http.StatusOK {
		t.Fatalf("refresh with the minted token: status = %d body = %s, want 200", status, b)
	}
}

// TestADeviceGrantStartsANewChainAfterARevocation: a replay revokes the old
// chain, and the login that recovers from it must not inherit that verdict.
// spent stays, so the replayed token still reports reuse.
func TestADeviceGrantStartsANewChainAfterARevocation(t *testing.T) {
	s := New()
	defer s.Close()
	_, stolen := s.Tokens()

	if status, b := post(t, s, stolen); status != http.StatusOK {
		t.Fatalf("first refresh: status = %d body = %s", status, b)
	}
	if status, _ := post(t, s, stolen); status == http.StatusOK {
		t.Fatalf("replay: status = %d, want a refusal", status)
	}
	if !s.Revoked() {
		t.Fatal("the replay did not revoke the chain; the test is not setting the state it claims")
	}

	refresh := deviceGrant(t, s)
	if s.Revoked() {
		t.Fatal("the device grant left the old chain's revocation in place")
	}
	if status, b := post(t, s, refresh); status != http.StatusOK {
		t.Fatalf("refresh with the new chain's token: status = %d body = %s, want 200: a login is a new chain", status, b)
	}
	if status, _ := post(t, s, stolen); status == http.StatusOK {
		t.Fatalf("replaying the old token after the login: status = %d, want a refusal", status)
	}
}

// TestASecondDeviceGrantGetsANewCode: the stub outlives one login, and a code is
// single-use. Reusing the consumed code would answer invalid_grant on the second
// login's first poll, which is a stub bug a test would blame on the client. The
// replaced code must stay refused, so "new code" does not mean "forgiving".
func TestASecondDeviceGrantGetsANewCode(t *testing.T) {
	s := New()
	defer s.Close()

	firstCode := deviceCode(t, s)
	first := deviceGrantWith(t, s, firstCode)
	secondCode := deviceCode(t, s)
	if secondCode == firstCode {
		t.Fatalf("second code = %q, want a new one", secondCode)
	}
	second := deviceGrantWith(t, s, secondCode)
	if first == second {
		t.Fatal("two logins minted the same chain: a device grant replaces it")
	}
	if status, b := post(t, s, second); status != http.StatusOK {
		t.Fatalf("refresh with the second login's token: status = %d body = %s, want 200", status, b)
	}
	if status, _ := post(t, s, first); status == http.StatusOK {
		t.Fatal("the first chain's token still refreshes after the second login replaced it")
	}

	// Polling the consumed code after a new one was issued is a replay, not a
	// second grant.
	resp, err := http.PostForm(s.URL()+"/api/oauth/token", url.Values{
		"grant_type":  {deviceGrantType},
		"client_id":   {"hermes-cli"},
		"device_code": {firstCode},
	})
	status, pollBody := body(t, resp, err)
	if status == http.StatusOK {
		t.Fatalf("the consumed code granted again: %s", pollBody)
	}
}

// deviceCode asks for a code and returns it.
func deviceCode(t *testing.T, s *Server) string {
	t.Helper()
	resp, err := http.PostForm(s.URL()+"/api/oauth/device/code", url.Values{
		"client_id": {"hermes-cli"},
		"scope":     {"inference:invoke"},
	})
	_, codeBody := body(t, resp, err)
	var code struct {
		DeviceCode string `json:"device_code"`
	}
	if err := json.Unmarshal([]byte(codeBody), &code); err != nil || code.DeviceCode == "" {
		t.Fatalf("device code answer = %q (%v), want a device_code", codeBody, err)
	}
	return code.DeviceCode
}

// deviceGrantWith polls one code until it grants and returns the refresh token.
func deviceGrantWith(t *testing.T, s *Server, code string) string {
	t.Helper()
	for i := 0; i < 5; i++ {
		resp, err := http.PostForm(s.URL()+"/api/oauth/token", url.Values{
			"grant_type":  {deviceGrantType},
			"client_id":   {"hermes-cli"},
			"device_code": {code},
		})
		_, pollBody := body(t, resp, err)
		var tok struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.Unmarshal([]byte(pollBody), &tok); err != nil {
			t.Fatalf("poll answer %q is not JSON: %v", pollBody, err)
		}
		if tok.RefreshToken != "" {
			return tok.RefreshToken
		}
	}
	t.Fatalf("no grant for code %s after 5 polls", code)
	return ""
}
