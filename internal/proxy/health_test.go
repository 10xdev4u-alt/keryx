package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// countingCredential records every token read and refresh attempt. /health must
// touch neither, so a zero count is the proof that the route is independent of
// the serving credential path.
type countingCredential struct {
	reads     atomic.Int32
	refreshes atomic.Int32
}

func (c *countingCredential) AccessToken(context.Context) (Token, error) {
	c.reads.Add(1)
	return Token{Value: "super-secret-access-token", Chain: "super-secret-chain"}, nil
}

func (c *countingCredential) Refresh(context.Context, Token) (Token, error) {
	c.refreshes.Add(1)
	return Token{}, errors.New("health must never refresh")
}

func healthTestServer(t *testing.T, up *upstream, tokens AccessTokens, rotator TokenRotator, health HealthFunc, logger *log.Logger) *Server {
	t.Helper()
	base, err := url.Parse(up.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		Upstream: base,
		Addr:     "127.0.0.1:8686",
		Tokens:   tokens,
		Rotator:  rotator,
		Health:   health,
		Logger:   logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fixedHealth(h Health) HealthFunc {
	return func(context.Context) Health { return h }
}

func healthCheckedAt() time.Time {
	return time.Date(2026, 12, 21, 12, 34, 56, 0, time.UTC)
}

func decodeHealth(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("health body is not one JSON object: %v: %s", err, body)
	}
	return got
}

func TestHealthGatesMatchTheRouteTable(t *testing.T) {
	cases := []struct {
		name       string
		req        request
		status     int
		code       string
		hitsHealth bool
	}{
		{
			name:   "wrong host is refused before health runs",
			req:    request{method: "GET", target: "/health", host: "evil.example:8686"},
			status: http.StatusForbidden, code: "host_not_allowed",
		},
		{
			name:   "wrong port is refused before health runs",
			req:    request{method: "GET", target: "/health", host: "127.0.0.1:8687"},
			status: http.StatusForbidden, code: "host_not_allowed",
		},
		{
			name:   "post is not a health method",
			req:    request{method: "POST", target: "/health"},
			status: http.StatusNotFound, code: "not_found",
		},
		{
			name:   "put is not a health method",
			req:    request{method: "PUT", target: "/health"},
			status: http.StatusNotFound, code: "not_found",
		},
		{
			name:   "head is not answered",
			req:    request{method: "HEAD", target: "/health"},
			status: http.StatusNotFound, code: "not_found",
		},
		{
			name:   "trailing slash is not health",
			req:    request{method: "GET", target: "/health/"},
			status: http.StatusNotFound, code: "not_found",
		},
		{
			name:   "cross-origin Origin is refused",
			req:    request{method: "GET", target: "/health", header: map[string]string{"Origin": "http://evil.example"}},
			status: http.StatusForbidden, code: "origin_not_allowed",
		},
		{
			name:   "https Origin is refused",
			req:    request{method: "GET", target: "/health", header: map[string]string{"Origin": "https://127.0.0.1:8686"}},
			status: http.StatusForbidden, code: "origin_not_allowed",
		},
		{
			name:   "cross-site Sec-Fetch-Site is refused",
			req:    request{method: "GET", target: "/health", header: map[string]string{"Sec-Fetch-Site": "cross-site"}},
			status: http.StatusForbidden, code: "fetch_site_not_allowed",
		},
		{
			name: "same-origin browser fetch is allowed",
			req: request{method: "GET", target: "/health", header: map[string]string{
				"Origin":         "http://127.0.0.1:8686",
				"Sec-Fetch-Site": "same-origin",
			}},
			status: http.StatusOK, hitsHealth: true,
		},
		{
			name:   "none Sec-Fetch-Site is allowed",
			req:    request{method: "GET", target: "/health", header: map[string]string{"Sec-Fetch-Site": "none"}},
			status: http.StatusOK, hitsHealth: true,
		},
		{
			name:   "query string does not change the route",
			req:    request{method: "GET", target: "/health?verbose=1"},
			status: http.StatusOK, hitsHealth: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, 200, `{"ok":true}`, nil)
			var calls atomic.Int32
			health := func(context.Context) Health {
				calls.Add(1)
				return Health{OK: true, State: HealthStateOK, JournalPhase: HealthJournalNone, CheckedAt: healthCheckedAt()}
			}
			s := healthTestServer(t, up, &countingCredential{}, nil, health, nil)
			w := do(s, c.req)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, c.status, w.Body.String())
			}
			if got := calls.Load(); (got > 0) != c.hitsHealth {
				t.Fatalf("health checker calls = %d, want called=%v", got, c.hitsHealth)
			}
			if c.code != "" && !strings.Contains(w.Body.String(), `"`+c.code+`"`) {
				t.Fatalf("refusal body = %s, want code %q", w.Body.String(), c.code)
			}
			if up.count() != 0 {
				t.Fatalf("health made %d upstream requests, want 0", up.count())
			}
		})
	}
}

func TestHealthBodyGateMatchesOtherRoutes(t *testing.T) {
	up := newUpstream(t, 200, `{"ok":true}`, nil)
	var calls atomic.Int32
	health := func(context.Context) Health {
		calls.Add(1)
		return Health{OK: true, State: HealthStateOK, JournalPhase: HealthJournalNone, CheckedAt: healthCheckedAt()}
	}
	s := healthTestServer(t, up, &countingCredential{}, nil, health, nil)

	// A declared length over the shared 10 MB cap is refused before the health
	// checker or anything else runs.
	req := httptest.NewRequest("GET", "http://127.0.0.1:8686/health", strings.NewReader("small"))
	req.Host = "127.0.0.1:8686"
	req.ContentLength = maxBody + 1
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /health body status = %d, want 413: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"request_too_large"`) {
		t.Fatalf("refusal body = %s", w.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatal("health checker ran for a refused oversized body")
	}

	// A small body passes the same gate as any other route and is ignored, never
	// echoed.
	w = do(s, request{
		method: "GET", target: "/health", body: "body-secret-value",
		header: map[string]string{"Authorization": "Bearer header-secret-value", "X-Secret": "x-secret-value"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if calls.Load() != 1 {
		t.Fatalf("health checker calls = %d, want 1", calls.Load())
	}
	for _, secret := range []string{"body-secret-value", "header-secret-value", "x-secret-value"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("health response leaked %q: %s", secret, w.Body.String())
		}
	}
}

func TestHealthNeverReadsTokenOrForwards(t *testing.T) {
	up := newUpstream(t, 200, `{"ok":true}`, nil)
	cred := &countingCredential{}
	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)
	health := fixedHealth(Health{
		OK: true, State: HealthStateOK, JournalPhase: HealthJournalNone, CheckedAt: healthCheckedAt(),
	})
	s := healthTestServer(t, up, cred, cred, health, logger)
	w := do(s, request{
		method: "GET", target: "/health",
		body: `{"prompt":"body-secret-token"}`,
		header: map[string]string{
			"Authorization": "Bearer bearer-secret-token",
			"X-Api-Key":     "api-key-secret-token",
		},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if cred.reads.Load() != 0 || cred.refreshes.Load() != 0 {
		t.Fatalf("/health touched credential: reads=%d refreshes=%d, want 0/0", cred.reads.Load(), cred.refreshes.Load())
	}
	if up.count() != 0 {
		t.Fatalf("/health made %d upstream requests, want 0", up.count())
	}
	combined := w.Body.String() + logBuf.String()
	for _, secret := range []string{"super-secret", "bearer-secret-token", "api-key-secret-token", "body-secret-token"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("/health response or log leaked %q: body=%s log=%s", secret, w.Body.String(), logBuf.String())
		}
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestHealthStatusMapping(t *testing.T) {
	checked := healthCheckedAt()
	cases := []struct {
		name       string
		health     Health
		wantStatus int
		wantOK     bool
		wantState  string
		wantReason string
		wantPhase  string
	}{
		{
			name:       "OK is healthy",
			health:     Health{OK: true, State: HealthStateOK, JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 200, wantOK: true, wantState: "OK", wantPhase: "none",
		},
		{
			name:       "EXPIRING is healthy because the ticker owns refresh",
			health:     Health{OK: true, State: HealthStateExpiring, JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 200, wantOK: true, wantState: "EXPIRING", wantPhase: "none",
		},
		{
			name: "UNKNOWN journal_sent with an unexpired token can serve",
			health: Health{OK: true, State: HealthStateUnknown, Reason: HealthReasonJournalSent,
				JournalPhase: HealthJournalSent, CheckedAt: checked},
			wantStatus: 200, wantOK: true, wantState: "UNKNOWN", wantReason: "journal_sent", wantPhase: "sent",
		},
		{
			name: "UNKNOWN journal_possibly_spent with an unexpired token can serve",
			health: Health{OK: true, State: HealthStateUnknown, Reason: HealthReasonJournalPossiblySpent,
				JournalPhase: HealthJournalAnswered, CheckedAt: checked},
			wantStatus: 200, wantOK: true, wantState: "UNKNOWN", wantReason: "journal_possibly_spent", wantPhase: "answered",
		},
		{
			name: "UNKNOWN state_changing with an unexpired token can serve",
			health: Health{OK: true, State: HealthStateUnknown, Reason: HealthReasonStateChanging,
				JournalPhase: HealthJournalUnknown, CheckedAt: checked},
			wantStatus: 200, wantOK: true, wantState: "UNKNOWN", wantReason: "state_changing", wantPhase: "unknown",
		},
		{
			name: "UNKNOWN chain_unvouched is unhealthy",
			health: Health{OK: true, State: HealthStateUnknown, Reason: HealthReasonChainUnvouched,
				JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantOK: false, wantState: "UNKNOWN", wantReason: "chain_unvouched", wantPhase: "none",
		},
		{
			name: "contradictory OK with corrupt journal fails closed",
			health: Health{OK: true, State: HealthStateOK,
				JournalPhase: HealthJournalCorrupt, CheckedAt: checked},
			wantStatus: 503, wantOK: false, wantState: "OK", wantPhase: "corrupt",
		},
		{
			name: "UNKNOWN authority_absent is unhealthy",
			health: Health{OK: false, State: HealthStateUnknown, Reason: HealthReasonAuthorityAbsent,
				JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "authority_absent", wantPhase: "none",
		},
		{
			name: "UNKNOWN authority_unreadable is unhealthy",
			health: Health{OK: false, State: HealthStateUnknown, Reason: HealthReasonAuthorityUnreadable,
				JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "authority_unreadable", wantPhase: "none",
		},
		{
			name: "UNKNOWN witness_unreadable is unhealthy",
			health: Health{OK: false, State: HealthStateUnknown, Reason: HealthReasonWitnessUnreadable,
				JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "witness_unreadable", wantPhase: "none",
		},
		{
			name: "UNKNOWN quarantine_unreadable is unhealthy",
			health: Health{OK: false, State: HealthStateUnknown, Reason: HealthReasonQuarantineUnreadable,
				JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "quarantine_unreadable", wantPhase: "none",
		},
		{
			name: "UNKNOWN lock_unverifiable fails closed",
			health: Health{OK: false, State: HealthStateUnknown, Reason: HealthReasonLockUnverifiable,
				JournalPhase: HealthJournalUnknown, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "lock_unverifiable", wantPhase: "unknown",
		},
		{
			name: "UNKNOWN journal_corrupt is unhealthy",
			health: Health{OK: false, State: HealthStateUnknown, Reason: HealthReasonJournalCorrupt,
				JournalPhase: HealthJournalCorrupt, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "journal_corrupt", wantPhase: "corrupt",
		},
		{
			name: "UNKNOWN journal_unreplayable is unhealthy",
			health: Health{OK: false, State: HealthStateUnknown, Reason: HealthReasonJournalUnreplayable,
				JournalPhase: HealthJournalAnswered, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "journal_unreplayable", wantPhase: "answered",
		},
		{
			name:       "QUARANTINED is unhealthy even with an unexpired token",
			health:     Health{OK: false, State: HealthStateQuarantined, JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantState: "QUARANTINED", wantPhase: "none",
		},
		{
			name:       "REGRESSED is unhealthy",
			health:     Health{OK: false, State: HealthStateRegressed, JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantState: "REGRESSED", wantPhase: "none",
		},
		{
			name:       "CHALLENGE is unhealthy",
			health:     Health{OK: false, State: HealthStateChallenge, JournalPhase: HealthJournalAnswered, CheckedAt: checked},
			wantStatus: 503, wantState: "CHALLENGE", wantPhase: "answered",
		},
		{
			name:       "a contradictory QUARANTINED/OK is forced to 503",
			health:     Health{OK: true, State: HealthStateQuarantined, JournalPhase: HealthJournalNone, CheckedAt: checked},
			wantStatus: 503, wantState: "QUARANTINED", wantPhase: "none",
		},
		{
			name: "a contradictory UNKNOWN/OK without a healthy reason is forced to 503",
			health: Health{OK: true, State: HealthStateUnknown, Reason: HealthReasonJournalCorrupt,
				JournalPhase: HealthJournalCorrupt, CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantReason: "journal_corrupt", wantPhase: "corrupt",
		},
		{
			name: "invalid enums fail closed to UNKNOWN/unknown",
			health: Health{OK: true, State: "BOGUS", Reason: "bogus_reason", JournalPhase: "bogus",
				CheckedAt: checked},
			wantStatus: 503, wantState: "UNKNOWN", wantPhase: "unknown",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, 200, `{"upstream":"must-not-run"}`, nil)
			s := healthTestServer(t, up, &countingCredential{}, nil, fixedHealth(c.health), nil)
			w := do(s, request{method: "GET", target: "/health"})
			if w.Code != c.wantStatus {
				t.Fatalf("HTTP status = %d, want %d: %s", w.Code, c.wantStatus, w.Body.String())
			}
			if up.count() != 0 {
				t.Fatalf("upstream requests = %d, want 0", up.count())
			}
			got := decodeHealth(t, w.Body.Bytes())
			allowed := map[string]bool{"ok": true, "state": true, "reason": true, "journal_phase": true, "checked_at": true}
			for key := range got {
				if !allowed[key] {
					t.Fatalf("response has unexpected field %q: %s", key, w.Body.String())
				}
			}
			if got["ok"] != c.wantOK {
				t.Fatalf("ok = %v, want %v: %s", got["ok"], c.wantOK, w.Body.String())
			}
			if got["state"] != c.wantState {
				t.Fatalf("state = %v, want %q: %s", got["state"], c.wantState, w.Body.String())
			}
			if c.wantReason == "" {
				if _, ok := got["reason"]; ok {
					t.Fatalf("reason present for %s, want omitted: %s", c.wantState, w.Body.String())
				}
			} else if got["reason"] != c.wantReason {
				t.Fatalf("reason = %v, want %q: %s", got["reason"], c.wantReason, w.Body.String())
			}
			if got["journal_phase"] != c.wantPhase {
				t.Fatalf("journal_phase = %v, want %q: %s", got["journal_phase"], c.wantPhase, w.Body.String())
			}
			if got["checked_at"] != checked.Format(time.RFC3339) {
				t.Fatalf("checked_at = %v, want %s", got["checked_at"], checked.Format(time.RFC3339))
			}
		})
	}
}

func TestHealthUnconfiguredFailsClosed(t *testing.T) {
	up := newUpstream(t, 200, `{"ok":true}`, nil)
	base, err := url.Parse(up.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokenStub{token: "tok"}})
	if err != nil {
		t.Fatal(err)
	}
	w := do(s, request{method: "GET", target: "/health"})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when Health is nil: %s", w.Code, w.Body.String())
	}
	got := decodeHealth(t, w.Body.Bytes())
	if got["ok"] != false || got["state"] != "UNKNOWN" || got["journal_phase"] != "unknown" {
		t.Fatalf("unconfigured /health body = %s, want closed fail-closed UNKNOWN", w.Body.String())
	}
	if _, ok := got["reason"]; ok {
		t.Fatalf("unconfigured /health carried a reason: %s", w.Body.String())
	}
	if up.count() != 0 {
		t.Fatalf("unconfigured /health reached upstream %d times", up.count())
	}
}

func TestHealthStructHasNoArbitraryStringsOrBytes(t *testing.T) {
	typ := reflect.TypeOf(Health{})
	bytesType := reflect.TypeOf([]byte{})
	stringType := reflect.TypeOf("")
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type == bytesType || (f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8) {
			t.Errorf("field %s has a []byte type: health may not carry bodies or headers", f.Name)
		}
		if f.Type == stringType {
			t.Errorf("field %s is an arbitrary string: use a closed enum, bool or timestamp", f.Name)
		}
	}
	payload := reflect.TypeOf(healthPayload{})
	for i := 0; i < payload.NumField(); i++ {
		f := payload.Field(i)
		if f.Type == bytesType || f.Type == stringType {
			t.Errorf("wire field %s is an arbitrary string or bytes: use a closed enum", f.Name)
		}
	}
}
