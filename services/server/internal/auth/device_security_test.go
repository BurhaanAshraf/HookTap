package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
)

type memWindowEntry struct {
	count     int
	expiresAt time.Time
}

type fakeClockRateLimiter struct {
	mu      sync.Mutex
	now     time.Time
	entries map[string]*memWindowEntry
	err     error
}

func newFakeClockRateLimiter(start time.Time) *fakeClockRateLimiter {
	return &fakeClockRateLimiter{
		now:     start,
		entries: make(map[string]*memWindowEntry),
	}
}

func (l *fakeClockRateLimiter) Advance(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = l.now.Add(d)
}

func (l *fakeClockRateLimiter) SetError(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.err = err
}

func (l *fakeClockRateLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return false, 0, l.err
	}
	e, ok := l.entries[key]
	if !ok || !l.now.Before(e.expiresAt) {
		e = &memWindowEntry{count: 0, expiresAt: l.now.Add(window)}
		l.entries[key] = e
	}
	e.count++
	if e.count <= limit {
		return true, 0, nil
	}
	rem := int(e.expiresAt.Sub(l.now).Seconds())
	if rem < 1 {
		rem = 1
	}
	return false, rem, nil
}

func (l *fakeClockRateLimiter) Check(_ context.Context, key string, limit int) (bool, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return false, 0, l.err
	}
	e, ok := l.entries[key]
	if !ok || !l.now.Before(e.expiresAt) {
		return true, 0, nil
	}
	if e.count < limit {
		return true, 0, nil
	}
	rem := int(e.expiresAt.Sub(l.now).Seconds())
	if rem < 1 {
		rem = 1
	}
	return false, rem, nil
}

func newDeviceSecurityServer(t *testing.T, opts auth.Options, lim ratelimit.RateLimiter) (*gin.Engine, *memStore) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cipher, err := crypto.NewCipherFromHex(testHexKey)
	if err != nil {
		t.Fatalf("NewCipherFromHex: %v", err)
	}
	store := newMemStore()
	if opts.AppEnv == "" {
		opts.AppEnv = "test"
	}
	if opts.WebOrigin == "" {
		opts.WebOrigin = "http://localhost:3000"
	}
	if opts.SessionSecret == "" {
		opts.SessionSecret = "test-session-secret-32-bytes-long!!"
	}
	opts.DevLoginBypass = true

	authHandler := auth.NewHandler(store, cipher, nil, opts).WithRateLimiter(lim)

	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	v1 := r.Group("/api/v1/auth")
	v1.POST("/dev-login", authHandler.DevLogin)
	v1.POST("/device/start", authHandler.DeviceStart)
	v1.POST("/device/approve", authHandler.RequireSession(), authHandler.DeviceApprove)
	v1.POST("/device/deny", authHandler.RequireSession(), authHandler.DeviceDeny)
	v1.POST("/device/poll", authHandler.DevicePoll)
	return r, store
}

func TestDeviceStartRateLimitAndFailClosed(t *testing.T) {
	t.Cleanup(ratelimit.ResetErrorLogThrottle)
	lim := newFakeClockRateLimiter(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	r, _ := newDeviceSecurityServer(t, auth.Options{
		DeviceStartRateLimitPerHr: 3,
	}, lim)

	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil)
		req.RemoteAddr = "198.51.100.20:1111"
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("start #%d: got %d, want 200 (%s)", i, rec.Code, rec.Body.String())
		}
	}

	// 4th request from same IP -> 429 + Retry-After.
	req4 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil)
	req4.RemoteAddr = "198.51.100.20:1111"
	rec4 := httptest.NewRecorder()
	r.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusTooManyRequests || rec4.Header().Get("Retry-After") == "" {
		t.Fatalf("4th start: got %d Retry-After=%q, want 429 + Retry-After", rec4.Code, rec4.Header().Get("Retry-After"))
	}

	// Limiter backend error -> fail closed with 503 + Retry-After.
	lim.SetError(errors.New("redis unavailable"))
	reqErr := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil)
	reqErr.RemoteAddr = "198.51.100.21:2222"
	recErr := httptest.NewRecorder()
	r.ServeHTTP(recErr, reqErr)
	if recErr.Code != http.StatusServiceUnavailable || recErr.Header().Get("Retry-After") == "" {
		t.Fatalf("fail-closed start: got %d Retry-After=%q, want 503 + Retry-After", recErr.Code, recErr.Header().Get("Retry-After"))
	}
}

func TestDevicePollRateLimitsSlowDownAndFailClosed(t *testing.T) {
	t.Cleanup(ratelimit.ResetErrorLogThrottle)
	lim := newFakeClockRateLimiter(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	r, _ := newDeviceSecurityServer(t, auth.Options{
		DevicePollRateLimitPerMin: 5,
		DevicePollMinInterval:     4 * time.Second,
	}, lim)
	cookieA := devLoginCookie(t, r, 6001, "alice")

	// Start a device code.
	startRec := httptest.NewRecorder()
	startReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil)
	startReq.RemoteAddr = "198.51.100.30:1000"
	r.ServeHTTP(startRec, startReq)
	var started struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &started)
	pollPayload, _ := json.Marshal(map[string]string{"device_code": started.DeviceCode})

	doPoll := func(remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/poll", bytes.NewReader(pollPayload))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// 1st poll -> authorization_pending.
	rec1 := doPoll("198.51.100.30:1000")
	if rec1.Code != http.StatusBadRequest || !strings.Contains(rec1.Body.String(), "authorization_pending") {
		t.Fatalf("1st poll: got %d %s, want 400 authorization_pending", rec1.Code, rec1.Body.String())
	}

	// Immediate 2nd poll within 4s -> RFC 8628 400 slow_down.
	lim.Advance(1 * time.Second)
	rec2 := doPoll("198.51.100.30:1000")
	if rec2.Code != http.StatusBadRequest || !strings.Contains(rec2.Body.String(), "slow_down") {
		t.Fatalf("rapid 2nd poll: got %d %s, want 400 slow_down", rec2.Code, rec2.Body.String())
	}

	// Approve the code, advance past 4s cadence window, and poll -> 200 with token.
	appBody, _ := json.Marshal(map[string]string{"user_code": started.UserCode})
	appReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(appBody))
	appReq.Header.Set("Content-Type", "application/json")
	appReq.AddCookie(cookieA)
	appRec := httptest.NewRecorder()
	r.ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve: got %d %s", appRec.Code, appRec.Body.String())
	}

	lim.Advance(4 * time.Second)
	rec3 := doPoll("198.51.100.30:1000")
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "ht_live_") {
		t.Fatalf("poll after cadence window: got %d %s, want 200 + token", rec3.Code, rec3.Body.String())
	}

	// Per-IP hard cap (limit=5): 3 polls already made from .30; 4th & 5th pass IP check, 6th gets 429.
	lim.Advance(5 * time.Second)
	_ = doPoll("198.51.100.30:1000") // #4
	lim.Advance(5 * time.Second)
	_ = doPoll("198.51.100.30:1000") // #5
	lim.Advance(5 * time.Second)
	rec6 := doPoll("198.51.100.30:1000") // #6 -> 429
	if rec6.Code != http.StatusTooManyRequests || rec6.Header().Get("Retry-After") == "" {
		t.Fatalf("6th poll exceeding IP cap: got %d Retry-After=%q, want 429 + Retry-After", rec6.Code, rec6.Header().Get("Retry-After"))
	}

	// Backend error -> fail closed with 503.
	lim.SetError(errors.New("redis down"))
	recErr := doPoll("198.51.100.31:1000")
	if recErr.Code != http.StatusServiceUnavailable || recErr.Header().Get("Retry-After") == "" {
		t.Fatalf("fail-closed poll: got %d Retry-After=%q, want 503 + Retry-After", recErr.Code, recErr.Header().Get("Retry-After"))
	}
}

func TestDeviceApproveRateLimitLockoutAndSanitizedTokenName(t *testing.T) {
	t.Cleanup(ratelimit.ResetErrorLogThrottle)
	lim := newFakeClockRateLimiter(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	r, store := newDeviceSecurityServer(t, auth.Options{
		DeviceApproveRateLimitPerMin: 10,
		DeviceApproveMaxFailures:     3,
		DeviceApproveLockoutWindow:   300 * time.Second,
	}, lim)
	cookieA := devLoginCookie(t, r, 7001, "alice")
	cookieB := devLoginCookie(t, r, 7002, "bob")

	// Start a real device code for Alice.
	startRec := httptest.NewRecorder()
	r.ServeHTTP(startRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil))
	var started struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &started)

	postApprove := func(cookie *http.Cookie, payload map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// 3 invalid codes trigger lockout for Alice.
	for i := 1; i <= 3; i++ {
		rec := postApprove(cookieA, map[string]string{"user_code": "XXXX-YYYY"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid attempt #%d: got %d, want 400 (%s)", i, rec.Code, rec.Body.String())
		}
	}

	// 4th attempt with the VALID code must be rejected with 429 + Retry-After due to lockout!
	lockedRec := postApprove(cookieA, map[string]string{"user_code": started.UserCode})
	if lockedRec.Code != http.StatusTooManyRequests || lockedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("valid code during lockout: got %d Retry-After=%q, want 429 + Retry-After (%s)",
			lockedRec.Code, lockedRec.Header().Get("Retry-After"), lockedRec.Body.String())
	}

	// Advance past 300s lockout window -> valid code succeeds with sanitized token_name (control chars stripped & capped at 64).
	lim.Advance(301 * time.Second)
	rawName := "  my-\x1b[31mwork\x00-" + strings.Repeat("x", 80) + "  "
	okRec := postApprove(cookieA, map[string]string{
		"user_code":  started.UserCode,
		"token_name": rawName,
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("approve after lockout expiry: got %d (%s)", okRec.Code, okRec.Body.String())
	}
	var resp struct {
		Status    string `json:"status"`
		TokenName string `json:"token_name"`
	}
	_ = json.Unmarshal(okRec.Body.Bytes(), &resp)
	if resp.Status != "approved" || len([]rune(resp.TokenName)) != 64 {
		t.Fatalf("expected approved with 64-rune sanitized token_name, got status=%q len=%d name=%q", resp.Status, len([]rune(resp.TokenName)), resp.TokenName)
	}
	if strings.ContainsAny(resp.TokenName, "\x00\x1b") {
		t.Fatalf("control chars leaked into token_name: %q", resp.TokenName)
	}
	// Verify stored token name in cliTokens matches.
	store.mu.Lock()
	foundName := ""
	for _, tok := range store.cliTokens {
		foundName = tok.name
	}
	store.mu.Unlock()
	if foundName != resp.TokenName {
		t.Fatalf("persisted cli_tokens.name = %q, want %q", foundName, resp.TokenName)
	}

	// Test per-user approve rate limit (limit=10) on Bob using a fresh handler with higher lockout threshold.
	lim2 := newFakeClockRateLimiter(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	r2, _ := newDeviceSecurityServer(t, auth.Options{
		DeviceApproveRateLimitPerMin: 2,
		DeviceApproveMaxFailures:     10,
	}, lim2)
	cookieB2 := devLoginCookie(t, r2, 7003, "bob2")
	_ = cookieB

	for i := 1; i <= 2; i++ {
		b, _ := json.Marshal(map[string]string{"user_code": "BAD1-BAD2"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookieB2)
		rec := httptest.NewRecorder()
		r2.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bob2 attempt #%d: got %d, want 400", i, rec.Code)
		}
	}
	b, _ := json.Marshal(map[string]string{"user_code": "BAD1-BAD2"})
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(b))
	req3.Header.Set("Content-Type", "application/json")
	req3.AddCookie(cookieB2)
	rec3 := httptest.NewRecorder()
	r2.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests || rec3.Header().Get("Retry-After") == "" {
		t.Fatalf("bob2 3rd attempt exceeding per-user limit: got %d Retry-After=%q, want 429", rec3.Code, rec3.Header().Get("Retry-After"))
	}

	// Fail closed on limiter error -> 503.
	lim2.SetError(errors.New("redis timeout"))
	reqErr := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(b))
	reqErr.Header.Set("Content-Type", "application/json")
	reqErr.AddCookie(cookieB2)
	recErr := httptest.NewRecorder()
	r2.ServeHTTP(recErr, reqErr)
	if recErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("fail-closed approve: got %d, want 503", recErr.Code)
	}
}

func TestDeviceDenyFlowAndAccessDeniedPoll(t *testing.T) {
	t.Cleanup(ratelimit.ResetErrorLogThrottle)
	lim := newFakeClockRateLimiter(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	r, _ := newDeviceSecurityServer(t, auth.Options{
		DevicePollMinInterval: 4 * time.Second,
	}, lim)
	cookieA := devLoginCookie(t, r, 8001, "alice")

	// Start device flow.
	startRec := httptest.NewRecorder()
	r.ServeHTTP(startRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil))
	var started struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &started)

	// Unauthenticated /deny -> 401.
	denyBody, _ := json.Marshal(map[string]string{"user_code": started.UserCode})
	unauthRec := httptest.NewRecorder()
	r.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/deny", bytes.NewReader(denyBody)))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth deny: got %d, want 401", unauthRec.Code)
	}

	// Authenticated /deny -> 200 {"status":"denied"}.
	denyReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/deny", bytes.NewReader(denyBody))
	denyReq.Header.Set("Content-Type", "application/json")
	denyReq.AddCookie(cookieA)
	denyRec := httptest.NewRecorder()
	r.ServeHTTP(denyRec, denyReq)
	if denyRec.Code != http.StatusOK || !strings.Contains(denyRec.Body.String(), `"denied"`) {
		t.Fatalf("authenticated deny: got %d %s, want 200 denied", denyRec.Code, denyRec.Body.String())
	}

	// Poll after deny -> 400 {"error":"access_denied"}.
	pollBody, _ := json.Marshal(map[string]string{"device_code": started.DeviceCode})
	pollReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/poll", bytes.NewReader(pollBody))
	pollReq.Header.Set("Content-Type", "application/json")
	pollRec := httptest.NewRecorder()
	r.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusBadRequest || !strings.Contains(pollRec.Body.String(), "access_denied") {
		t.Fatalf("poll after deny: got %d %s, want 400 access_denied", pollRec.Code, pollRec.Body.String())
	}

	// Approving an already-denied code must fail with 400.
	appReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(denyBody))
	appReq.Header.Set("Content-Type", "application/json")
	appReq.AddCookie(cookieA)
	appRec := httptest.NewRecorder()
	r.ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusBadRequest {
		t.Fatalf("approve already-denied code: got %d, want 400", appRec.Code)
	}

	// Fail closed on limiter error -> 503.
	lim.SetError(errors.New("redis down"))
	errReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/deny", bytes.NewReader(denyBody))
	errReq.Header.Set("Content-Type", "application/json")
	errReq.AddCookie(cookieA)
	errRec := httptest.NewRecorder()
	r.ServeHTTP(errRec, errReq)
	if errRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("fail-closed deny: got %d, want 503", errRec.Code)
	}
}
