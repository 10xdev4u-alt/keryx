package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

type healthResponse struct {
	OK           bool   `json:"ok"`
	State        string `json:"state"`
	Reason       string `json:"reason"`
	JournalPhase string `json:"journal_phase"`
	CheckedAt    string `json:"checked_at"`
}

func getHealth(t *testing.T, addr string) (int, healthResponse, string) {
	t.Helper()
	resp := do(t, addr, "GET", "/health", "")
	body := readAll(t, resp.Body)
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("/health Content-Type = %q, want application/json", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("/health Cache-Control = %q, want no-store", got)
	}
	var h healthResponse
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		t.Fatalf("/health body is not one JSON object: %v: %s", err, body)
	}
	if h.CheckedAt == "" {
		t.Fatalf("/health body has no checked_at: %s", body)
	}
	if _, err := time.Parse(time.RFC3339Nano, h.CheckedAt); err != nil {
		t.Fatalf("/health checked_at %q is not RFC3339: %v", h.CheckedAt, err)
	}
	return resp.StatusCode, h, body
}

func startHealthFixture(t *testing.T, auth, state string, refreshEvery time.Duration) (*runningServe, *fakePortal, *fakePortal) {
	t.Helper()
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	t.Cleanup(upstreamSrv.Close)
	token, tokenURL := newTokenEndpoint(t)
	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state, refreshEvery: refreshEvery,
	})
	t.Cleanup(func() {
		s.cancel()
		select {
		case code := <-s.done:
			if code != 0 {
				t.Errorf("serve exit = %d, want 0:\n%s", code, s.errOut.String())
			}
		case <-time.After(20 * time.Second):
			t.Errorf("serve did not stop during cleanup:\n%s", s.errOut.String())
		}
	})
	return s, upstream, token
}

func writeHealthJournal(t *testing.T, state string, j cred.Journal) {
	t.Helper()
	if err := cred.WriteJournal(cred.JournalPath(state), j); err != nil {
		t.Fatal(err)
	}
}

func writeHealthQuarantine(t *testing.T, state string, q cred.Quarantine) {
	t.Helper()
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cred.QuarantinePath(state), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeHealthWitness(t *testing.T, state string, epoch int64, refresh string) {
	t.Helper()
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(map[string]any{
		"epoch":               epoch,
		"refresh_fingerprint": cred.Fingerprint(refresh),
		"credential_chain":    serveChainID(refresh),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cred.WitnessPath(state), append(doc, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServeHealthOKIsDiskOnly(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s, upstream, token := startHealthFixture(t, auth, state, time.Hour)

	// The route is live before any request and has created no journal or
	// quarantine; snapshot the tree to prove /health changes nothing.
	before := map[string]string{}
	for _, name := range []string{"auth.lock", "refresh-inflight.json", "credential-quarantine.json", "credential-epoch"} {
		for _, path := range []string{cred.AuthLockPath(auth), filepath.Join(state, name)} {
			if data, err := os.ReadFile(path); err == nil {
				before[path] = string(data)
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
	}

	status, h, body := getHealth(t, s.addr)
	if status != http.StatusOK {
		t.Fatalf("/health status = %d, want 200: %s", status, body)
	}
	if !h.OK || h.State != "OK" || h.Reason != "" || h.JournalPhase != "none" {
		t.Fatalf("/health = %+v, want ok=true state=OK no reason journal=none", h)
	}
	if len(upstream.seen()) != 0 {
		t.Fatalf("/health made %d upstream requests, want 0", len(upstream.seen()))
	}
	if token.refreshPosts() != 0 {
		t.Fatalf("/health made %d refresh POSTs, want 0", token.refreshPosts())
	}
	for path, want := range before {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s disappeared after /health: %v", path, err)
		}
		if string(data) != want {
			t.Fatalf("/health rewrote %s", path)
		}
	}
	for _, name := range []string{"refresh-inflight.json", "credential-quarantine.json"} {
		if _, err := os.Stat(filepath.Join(state, name)); !os.IsNotExist(err) {
			t.Fatalf("/health created %s (err=%v)", name, err)
		}
	}
}

func TestServeHealthStateMapping(t *testing.T) {
	now := time.Now()
	refreshFP := cred.Fingerprint("rt-a")

	cases := []struct {
		name       string
		before     func(t *testing.T, auth, state string)
		after      func(t *testing.T, auth, state string)
		wantStatus int
		wantOK     bool
		wantState  string
		wantReason string
		wantPhase  string
	}{
		{
			name: "EXPIRING is healthy",
			before: func(t *testing.T, auth, state string) {
				writeAuthority(t, auth, "tok-a", "rt-a", now.Add(5*time.Minute))
			},
			wantStatus: 200, wantOK: true, wantState: "EXPIRING", wantPhase: "none",
		},
		{
			name: "sent journal with unexpired token is healthy",
			before: func(t *testing.T, auth, state string) {
				writeAuthority(t, auth, "tok-a", "rt-a", now.Add(time.Hour))
				writeHealthJournal(t, state, cred.Journal{
					Phase: cred.PhaseSent, Epoch: 0, SentAt: now, RefreshFingerprint: refreshFP,
				})
			},
			wantStatus: 200, wantOK: true, wantState: "UNKNOWN", wantReason: "journal_sent", wantPhase: "sent",
		},
		{
			name: "sent journal with expired token is unhealthy",
			before: func(t *testing.T, auth, state string) {
				writeAuthority(t, auth, "tok-a", "rt-a", now.Add(-time.Minute))
				writeHealthJournal(t, state, cred.Journal{
					Phase: cred.PhaseSent, Epoch: 0, SentAt: now, RefreshFingerprint: refreshFP,
				})
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "journal_sent", wantPhase: "sent",
		},
		{
			name: "possibly-spent journal with unexpired token is healthy",
			before: func(t *testing.T, auth, state string) {
				writeAuthority(t, auth, "tok-a", "rt-a", now.Add(time.Hour))
				writeHealthJournal(t, state, cred.Journal{
					Phase: cred.PhaseAnswered, Epoch: 0, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 500, Body: `{"error":"server_error"}`,
				})
			},
			wantStatus: 200, wantOK: true, wantState: "UNKNOWN", wantReason: "journal_possibly_spent", wantPhase: "answered",
		},
		{
			name: "possibly-spent journal with expired token is unhealthy",
			before: func(t *testing.T, auth, state string) {
				writeAuthority(t, auth, "tok-a", "rt-a", now.Add(-time.Minute))
				writeHealthJournal(t, state, cred.Journal{
					Phase: cred.PhaseAnswered, Epoch: 0, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 500, Body: `{"error":"server_error"}`,
				})
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "journal_possibly_spent", wantPhase: "answered",
		},
		{
			name: "quarantined grant is unhealthy even with an unexpired token",
			after: func(t *testing.T, auth, state string) {
				writeHealthQuarantine(t, state, cred.Quarantine{
					RefreshFingerprint: refreshFP, EpochSet: false, Reason: "terminal_refusal",
				})
			},
			wantStatus: 503, wantOK: false, wantState: "QUARANTINED", wantPhase: "none",
		},
		{
			name: "regressed witness is unhealthy",
			before: func(t *testing.T, auth, state string) {
				writeAuthorityAtEpoch(t, auth, "tok-a", "rt-a", now.Add(time.Hour), 7)
			},
			after: func(t *testing.T, auth, state string) {
				writeHealthWitness(t, state, 8, "rt-a")
			},
			wantStatus: 503, wantOK: false, wantState: "REGRESSED", wantPhase: "none",
		},
		{
			name: "challenge journal is unhealthy",
			after: func(t *testing.T, auth, state string) {
				writeHealthJournal(t, state, cred.Journal{
					Phase: cred.PhaseAnswered, Epoch: 0, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 428, Body: `{"error":"challenge_required"}`,
				})
			},
			wantStatus: 503, wantOK: false, wantState: "CHALLENGE", wantPhase: "answered",
		},
		{
			name: "corrupt journal is unhealthy",
			after: func(t *testing.T, auth, state string) {
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cred.JournalPath(state), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "journal_corrupt", wantPhase: "corrupt",
		},
		{
			name: "unreplayable answered 200 journal is unhealthy",
			after: func(t *testing.T, auth, state string) {
				writeHealthJournal(t, state, cred.Journal{
					Phase: cred.PhaseAnswered, Epoch: 0, SentAt: now, AnsweredAt: now,
					RefreshFingerprint: refreshFP, Status: 200, Body: "not-json",
				})
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "journal_unreplayable", wantPhase: "answered",
		},
		{
			name: "absent authority is unhealthy",
			after: func(t *testing.T, auth, state string) {
				if err := os.Remove(auth); err != nil {
					t.Fatal(err)
				}
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "authority_absent", wantPhase: "none",
		},
		{
			name: "unreadable authority is unhealthy",
			after: func(t *testing.T, auth, state string) {
				if err := os.WriteFile(auth, []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "authority_unreadable", wantPhase: "none",
		},
		{
			name: "unreadable witness is unhealthy",
			after: func(t *testing.T, auth, state string) {
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cred.WitnessPath(state), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "witness_unreadable", wantPhase: "none",
		},
		{
			name: "unreadable quarantine is unhealthy",
			after: func(t *testing.T, auth, state string) {
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cred.QuarantinePath(state), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "quarantine_unreadable", wantPhase: "none",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := filepath.Join(dir, ".hermes", "auth.json")
			state := filepath.Join(dir, "state")
			if c.before != nil {
				c.before(t, auth, state)
			} else {
				writeAuthority(t, auth, "tok-a", "rt-a", now.Add(time.Hour))
			}

			// An hour-long ticker never fires during the test; health must not
			// refresh or POST by itself.
			s, upstream, token := startHealthFixture(t, auth, state, time.Hour)
			if c.after != nil {
				c.after(t, auth, state)
			}

			status, h, body := getHealth(t, s.addr)
			if status != c.wantStatus {
				t.Fatalf("/health status = %d, want %d: %s", status, c.wantStatus, body)
			}
			if h.OK != c.wantOK || h.State != c.wantState || h.Reason != c.wantReason || h.JournalPhase != c.wantPhase {
				t.Fatalf("/health = %+v, want ok=%v state=%q reason=%q journal=%q: %s",
					h, c.wantOK, c.wantState, c.wantReason, c.wantPhase, body)
			}
			if len(upstream.seen()) != 0 {
				t.Fatalf("/health made %d upstream requests, want 0", len(upstream.seen()))
			}
			if token.refreshPosts() != 0 {
				t.Fatalf("/health or its setup made %d refresh POSTs, want 0", token.refreshPosts())
			}
		})
	}
}

func TestServeHealthDuringOwnTickerRefresh(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	// Inside the ten-minute refresh window so the first ticker tick is due.
	writeAuthority(t, auth, "tok-a", "rt-a", now.Add(5*time.Minute))

	// Hold the token POST after it reaches the portal, while the ticker holds
	// auth.lock. /health must answer 200 from the unexpired on-disk token
	// instead of reporting state_changing as a false 503.
	upstream := &fakePortal{}
	upstreamSrv := httptest.NewServer(upstream)
	t.Cleanup(upstreamSrv.Close)
	token, tokenURL := newTokenEndpoint(t)
	entered := make(chan struct{})
	hold := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(hold) }) }
	token.mu.Lock()
	token.entered = entered
	token.hold = hold
	token.mu.Unlock()

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state, refreshEvery: 20 * time.Millisecond,
	})
	defer s.stop(t)
	defer unblock() // LIFO: release the POST before stop waits for it

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the ticker refresh never reached the token endpoint:\n%s", s.errOut.String())
	}
	if token.refreshPosts() != 1 {
		t.Fatalf("refresh POSTs in flight = %d, want 1", token.refreshPosts())
	}

	status, h, body := getHealth(t, s.addr)
	if status != http.StatusOK {
		t.Fatalf("/health during own refresh status = %d, want 200: %s\nlog:\n%s", status, body, s.errOut.String())
	}
	if !h.OK || h.State != "UNKNOWN" || h.Reason != "state_changing" || h.JournalPhase != "unknown" {
		t.Fatalf("/health during own refresh = %+v, want ok=true UNKNOWN state_changing/unknown: %s", h, body)
	}
	if token.refreshPosts() != 1 {
		t.Fatalf("/health started a refresh: POSTs = %d, want still 1", token.refreshPosts())
	}
	if len(upstream.seen()) != 0 {
		t.Fatalf("/health made %d upstream requests, want 0", len(upstream.seen()))
	}
	// The lock file exists because the ticker created it; /health changed
	// nothing about it.
	if _, err := os.Stat(cred.AuthLockPath(auth)); err != nil {
		t.Fatalf("auth.lock missing while the refresh holds it: %v", err)
	}

	unblock()
	waitFor(t, "/health to return to OK after the refresh", func() bool {
		status, h, _ := getHealth(t, s.addr)
		return status == http.StatusOK && h.OK && h.State == "OK" && h.Reason == "" && h.JournalPhase == "none"
	})
	if token.refreshPosts() != 1 {
		t.Fatalf("refresh POSTs after recovery = %d, want 1 (health must not refresh)", token.refreshPosts())
	}
	if len(upstream.seen()) != 0 {
		t.Fatalf("/health made %d upstream requests after recovery, want 0", len(upstream.seen()))
	}
}

func TestServeHealthDuringLockedRefreshWithExpiredTokenIs503(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", now.Add(-time.Minute))

	// A 401 refresh is held after the access token has already expired: the
	// proxy has no unexpired token to serve, so /health must not report 200
	// from the lock fallback.
	upstream := &fakePortal{status: http.StatusUnauthorized}
	upstreamSrv := httptest.NewServer(upstream)
	t.Cleanup(upstreamSrv.Close)
	token, tokenURL := newTokenEndpoint(t)
	entered := make(chan struct{})
	hold := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(hold) }) }
	token.mu.Lock()
	token.entered = entered
	token.hold = hold
	token.mu.Unlock()

	s := startServe(t, serveOptions{
		addr: "127.0.0.1:0", upstream: mustURL(t, upstreamSrv.URL), portal: tokenURL,
		authPath: auth, stateDir: state, refreshEvery: time.Hour,
	})
	defer s.stop(t)
	defer unblock()

	// Drive the 401 path in the background; the handler blocks in Refresh while
	// holding auth.lock.
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp := do(t, s.addr, "GET", "/v1/models", "")
		resp.Body.Close()
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the 401 refresh never reached the token endpoint:\n%s", s.errOut.String())
	}
	status, h, body := getHealth(t, s.addr)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("/health during expired-token refresh = %d, want 503: %s", status, body)
	}
	if h.OK || h.State != "UNKNOWN" || h.Reason != "state_changing" {
		t.Fatalf("/health = %+v, want ok=false UNKNOWN state_changing: %s", h, body)
	}
	if token.refreshPosts() != 1 {
		t.Fatalf("/health started a second refresh: POSTs = %d, want 1", token.refreshPosts())
	}
	unblock()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the 401 request never finished after the refresh was released")
	}
}

func TestServeHealthDoesNotCreateAuthLock(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))

	s, upstream, token := startHealthFixture(t, auth, state, time.Hour)
	lockPath := cred.AuthLockPath(auth)
	// Boot's ProveExclusion created auth.lock. Remove it, then show /health and
	// a normal request neither need nor create it while no writer is running.
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	status, h, body := getHealth(t, s.addr)
	if status != http.StatusOK || !h.OK || h.State != "OK" {
		t.Fatalf("/health without auth.lock = %d %+v: %s", status, h, body)
	}
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("/health created auth.lock (err=%v)", err)
	}
	resp := do(t, s.addr, "GET", "/v1/models", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/models status = %d, want 200: %s", resp.StatusCode, readAll(t, resp.Body))
	}
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("a read-only proxy request created auth.lock (err=%v)", err)
	}
	if token.refreshPosts() != 0 || len(upstream.seen()) != 1 {
		t.Fatalf("refresh POSTs=%d upstream=%d, want 0/1", token.refreshPosts(), len(upstream.seen()))
	}
}

func TestServeHealthGatingEndToEnd(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, ".hermes", "auth.json")
	state := filepath.Join(dir, "state")
	writeAuthority(t, auth, "tok-a", "rt-a", time.Now().Add(time.Hour))
	s, upstream, token := startHealthFixture(t, auth, state, time.Hour)

	// Host gate.
	req, err := http.NewRequest("GET", "http://"+s.addr+"/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example:" + strings.TrimPrefix(s.addr[strings.LastIndex(s.addr, ":"):], ":")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "host_not_allowed") {
		t.Fatalf("bad Host /health = %d %s, want 403 host_not_allowed", resp.StatusCode, body)
	}
	// Wrong method is the same 404 as an unknown path.
	resp = do(t, s.addr, "POST", "/health", `{}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /health = %d, want 404", resp.StatusCode)
	}
	body = readAll(t, resp.Body)
	if !strings.Contains(body, "not_found") {
		t.Fatalf("POST /health refusal = %s", body)
	}
	if len(upstream.seen()) != 0 || token.refreshPosts() != 0 {
		t.Fatalf("refused /health reached upstream=%d token=%d", len(upstream.seen()), token.refreshPosts())
	}
}
