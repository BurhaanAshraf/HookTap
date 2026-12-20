package ingress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

type recordingLimiter struct {
	mu      sync.Mutex
	counts  map[string]int
	windows map[string]time.Duration
}

func newRecordingLimiter() *recordingLimiter {
	return &recordingLimiter{
		counts:  make(map[string]int),
		windows: make(map[string]time.Duration),
	}
}

func (l *recordingLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[key]++
	l.windows[key] = window
	if l.counts[key] <= limit {
		return true, 0, nil
	}
	retry := int(window.Seconds())
	if retry < 1 {
		retry = 1
	}
	return false, retry, nil
}

type failOnReadBody struct {
	t         *testing.T
	readCount atomic.Int32
}

func (b *failOnReadBody) Read(_ []byte) (int, error) {
	b.readCount.Add(1)
	b.t.Errorf("request body Read() must NOT be called when rate limit/daily cap is exceeded")
	return 0, errors.New("unexpected body read")
}

func (b *failOnReadBody) Close() error { return nil }

func newNonSandboxOKForwarder() *stubForwarder {
	return &stubForwarder{
		fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			return &tunnel.ForwardResult{
				StatusCode:    http.StatusOK,
				Headers:       map[string][]string{"Content-Type": {"application/json"}},
				Body:          []byte(`{"ok":true}`),
				AttemptStatus: "success",
			}, nil
		},
	}
}

func TestIngressNonSandboxPerEndpointRateLimit(t *testing.T) {
	userID := "usr-rl-ep"
	ep := &db.Endpoint{
		ID:                "ep-rl-1",
		UserID:            &userID,
		Slug:              "rl-ep-slug",
		Name:              "RL Endpoint",
		IsSandbox:         false,
		OfflineStatusCode: 202,
	}

	const perEndpointLimit = 4
	store := newMemoryStore(ep)
	lim := newRecordingLimiter()
	h := NewHandler(store, lim, &memoryPublisher{}, 2<<20, 7).
		WithTunnelForwarder(newNonSandboxOKForwarder(), store).
		WithIngressLimits(perEndpointLimit, 100, 1000)
	router := setupRouter(h, "")

	for i := 1; i <= perEndpointLimit; i++ {
		req := httptest.NewRequest(http.MethodPost, "/in/rl-ep-slug", bytes.NewReader([]byte(`{"n":1}`)))
		req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", i)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d/%d: expected 200, got %d (%s)", i, perEndpointLimit, rec.Code, rec.Body.String())
		}
	}

	// (N+1)th request -> 429 + Retry-After, zero extra DB inserts.
	req := httptest.NewRequest(http.MethodPost, "/in/rl-ep-slug", bytes.NewReader([]byte(`{"n":5}`)))
	req.RemoteAddr = "198.51.100.99:1234"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on (N+1)th request, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}
	if len(store.events) != perEndpointLimit {
		t.Fatalf("expected exactly %d DB inserts, got %d", perEndpointLimit, len(store.events))
	}
	if gotWin := lim.windows["rl:ingress:ep:ep-rl-1"]; gotWin != time.Minute {
		t.Fatalf("expected 1m window for rl:ingress:ep:ep-rl-1, got %v", gotWin)
	}
}

func TestIngressNonSandboxPerIPRateLimitWithTrustedProxies(t *testing.T) {
	userID := "usr-rl-ip"
	ep := &db.Endpoint{
		ID:                "ep-rl-ip",
		UserID:            &userID,
		Slug:              "rl-ip-slug",
		Name:              "RL IP Endpoint",
		IsSandbox:         false,
		OfflineStatusCode: 202,
	}

	const perIPLimit = 3
	store := newMemoryStore(ep)
	lim := newRecordingLimiter()
	h := NewHandler(store, lim, &memoryPublisher{}, 2<<20, 7).
		WithTunnelForwarder(newNonSandboxOKForwarder(), store).
		WithIngressLimits(100, perIPLimit, 1000)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	if err := router.SetTrustedProxies([]string{"10.0.0.0/8"}); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}
	router.Any("/in/:slug", h.Handle)

	sendFromIP := func(xff string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/in/rl-ip-slug", bytes.NewReader([]byte(`{}`)))
		req.RemoteAddr = "10.0.0.5:43210"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// IP A gets exactly perIPLimit allowed, then 429.
	for i := 1; i <= perIPLimit; i++ {
		if rec := sendFromIP("203.0.113.10"); rec.Code != http.StatusOK {
			t.Fatalf("IP A req %d: expected 200, got %d", i, rec.Code)
		}
	}
	recA4 := sendFromIP("203.0.113.10")
	if recA4.Code != http.StatusTooManyRequests || recA4.Header().Get("Retry-After") == "" {
		t.Fatalf("IP A req 4: expected 429 with Retry-After, got %d headers=%v", recA4.Code, recA4.Header())
	}

	// IP B is tracked independently and gets its full perIPLimit quota, then 429.
	for i := 1; i <= perIPLimit; i++ {
		if rec := sendFromIP("203.0.113.20"); rec.Code != http.StatusOK {
			t.Fatalf("IP B req %d: expected 200, got %d", i, rec.Code)
		}
	}
	recB4 := sendFromIP("203.0.113.20")
	if recB4.Code != http.StatusTooManyRequests || recB4.Header().Get("Retry-After") == "" {
		t.Fatalf("IP B req 4: expected 429 with Retry-After, got %d headers=%v", recB4.Code, recB4.Header())
	}

	if len(store.events) != 2*perIPLimit {
		t.Fatalf("expected %d DB inserts across both IPs, got %d", 2*perIPLimit, len(store.events))
	}
	if lim.windows["rl:ingress:ip:ep-rl-ip:203.0.113.10"] != time.Minute {
		t.Fatalf("expected per-IP key with 1m window for IP A, got %v", lim.windows)
	}
	if lim.windows["rl:ingress:ip:ep-rl-ip:203.0.113.20"] != time.Minute {
		t.Fatalf("expected per-IP key with 1m window for IP B, got %v", lim.windows)
	}
}

func TestIngressNonSandboxDailyCap(t *testing.T) {
	userID := "usr-rl-daily"
	ep := &db.Endpoint{
		ID:                "ep-rl-daily",
		UserID:            &userID,
		Slug:              "rl-daily-slug",
		Name:              "RL Daily",
		IsSandbox:         false,
		OfflineStatusCode: 202,
	}

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	const dailyCap = 3
	store := newMemoryStore(ep)
	lim := newRecordingLimiter()
	h := NewHandler(store, lim, &memoryPublisher{}, 2<<20, 7).
		WithTunnelForwarder(newNonSandboxOKForwarder(), store).
		WithIngressLimits(100, 100, dailyCap).
		WithClock(func() time.Time { return now })
	router := setupRouter(h, "")

	for i := 1; i <= dailyCap; i++ {
		req := httptest.NewRequest(http.MethodPost, "/in/rl-daily-slug", bytes.NewReader([]byte(`{}`)))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("daily req %d/%d: expected 200, got %d", i, dailyCap, rec.Code)
		}
	}

	// (M+1)th request -> 429 + Retry-After (6h = 21600s until UTC midnight), zero extra DB inserts.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/rl-daily-slug", bytes.NewReader([]byte(`{}`))))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on (M+1)th daily request, got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "21600" {
		t.Fatalf("expected Retry-After=21600 until next UTC midnight, got %q", got)
	}
	if len(store.events) != dailyCap {
		t.Fatalf("expected exactly %d DB inserts, got %d", dailyCap, len(store.events))
	}
	dailyKey := "rl:ingress:daily:ep-rl-daily:2026-12-20"
	if gotWin := lim.windows[dailyKey]; gotWin != 48*time.Hour {
		t.Fatalf("expected 48h TTL for %s, got %v", dailyKey, gotWin)
	}

	// Next UTC day uses a fresh bucket and allows requests again.
	now = time.Date(2026, 12, 21, 0, 0, 1, 0, time.UTC)
	recNextDay := httptest.NewRecorder()
	router.ServeHTTP(recNextDay, httptest.NewRequest(http.MethodPost, "/in/rl-daily-slug", bytes.NewReader([]byte(`{}`))))
	if recNextDay.Code != http.StatusOK {
		t.Fatalf("expected 200 on new UTC day, got %d (%s)", recNextDay.Code, recNextDay.Body.String())
	}
}

func TestIngressRateLimitEnforcedBeforeBodyRead(t *testing.T) {
	userID := "usr-before-read"
	ep := &db.Endpoint{
		ID:                "ep-before-read",
		UserID:            &userID,
		Slug:              "before-read",
		Name:              "Before Read",
		IsSandbox:         false,
		OfflineStatusCode: 202,
	}

	cases := []struct {
		name     string
		epLim    int
		ipLim    int
		dailyLim int
	}{
		{name: "per_ip_limit", epLim: 100, ipLim: 1, dailyLim: 100},
		{name: "per_endpoint_limit", epLim: 1, ipLim: 100, dailyLim: 100},
		{name: "daily_cap", epLim: 100, ipLim: 100, dailyLim: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore(ep)
			lim := newRecordingLimiter()
			// Small maxBodyBytes (128 bytes) so reading an oversized body would trigger 413.
			h := NewHandler(store, lim, &memoryPublisher{}, 128, 7).
				WithTunnelForwarder(newNonSandboxOKForwarder(), store).
				WithIngressLimits(tc.epLim, tc.ipLim, tc.dailyLim)
			router := setupRouter(h, "")

			// First small request consumes the limit of 1.
			rec1 := httptest.NewRecorder()
			router.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/in/before-read", bytes.NewReader([]byte(`{"ok":1}`))))
			if rec1.Code != http.StatusOK {
				t.Fatalf("first request expected 200, got %d", rec1.Code)
			}

			// Second request carries an oversized Content-Length and a body that fails the test on Read().
			body := &failOnReadBody{t: t}
			req2 := httptest.NewRequest(http.MethodPost, "/in/before-read", body)
			req2.ContentLength = 10 * 1024 * 1024
			rec2 := httptest.NewRecorder()
			router.ServeHTTP(rec2, req2)

			if rec2.Code != http.StatusTooManyRequests {
				t.Fatalf("expected 429 (not 413), got %d (%s)", rec2.Code, rec2.Body.String())
			}
			if body.readCount.Load() != 0 {
				t.Fatalf("expected 0 body reads on 429, got %d", body.readCount.Load())
			}
			if len(store.events) != 1 {
				t.Fatalf("expected only 1 DB insert, got %d", len(store.events))
			}
		})
	}
}

func TestIngressNonSandboxRedisDownFailsOpenAndLogsError(t *testing.T) {
	origOut := log.Writer()
	t.Cleanup(func() {
		log.SetOutput(origOut)
		ratelimit.ResetErrorLogThrottle()
	})
	ratelimit.ResetErrorLogThrottle()
	var buf bytes.Buffer
	log.SetOutput(&buf)

	userID := "usr-failopen"
	ep := &db.Endpoint{
		ID:                "ep-failopen",
		UserID:            &userID,
		Slug:              "failopen-ep",
		Name:              "Fail Open",
		IsSandbox:         false,
		OfflineStatusCode: 202,
	}
	store := newMemoryStore(ep)
	h := NewHandler(store, failingRateLimiter{}, &memoryPublisher{}, 2<<20, 7).
		WithTunnelForwarder(newNonSandboxOKForwarder(), store)
	router := setupRouter(h, "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/failopen-ep", bytes.NewReader([]byte(`{"hello":"world"}`))))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected real-endpoint ingress to fail open (200) on Redis error, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(store.events) != 1 {
		t.Fatalf("expected 1 persisted event on fail-open, got %d", len(store.events))
	}
	if !strings.Contains(buf.String(), "fail-open") || !strings.Contains(buf.String(), "redis connection refused") {
		t.Fatalf("expected fail-open Redis error to be logged, got %q", buf.String())
	}
}

func TestIngressSandboxLimitsUnchangedByNonSandboxCaps(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	sb := &db.Endpoint{
		ID:        "ep-sb-unchanged",
		Slug:      "sb-unchanged",
		Name:      "Sandbox",
		IsSandbox: true,
		ExpiresAt: &exp,
	}
	store := newMemoryStore(sb)
	h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).
		WithIngressLimits(1, 1, 1) // Must NOT affect sandbox endpoints.
	router := setupRouter(h, "")

	for i := 1; i <= 5; i++ {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/sb-unchanged", bytes.NewReader([]byte(`{}`))))
		if rec.Code != http.StatusOK {
			t.Fatalf("sandbox req %d: expected 200 (unaffected by non-sandbox caps), got %d", i, rec.Code)
		}
	}
}
