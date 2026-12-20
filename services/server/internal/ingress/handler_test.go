package ingress

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

type memoryStore struct {
	mu        sync.Mutex
	endpoints map[string]*db.Endpoint
	events    []*db.Event
}

func newMemoryStore(eps ...*db.Endpoint) *memoryStore {
	m := &memoryStore{endpoints: make(map[string]*db.Endpoint)}
	for _, ep := range eps {
		m.endpoints[ep.Slug] = ep
	}
	return m
}

func (s *memoryStore) GetEndpointBySlug(_ context.Context, slug string) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[slug]
	if !ok {
		return nil, db.ErrNotFound
	}
	return ep, nil
}

func (s *memoryStore) CountEventsByEndpoint(_ context.Context, endpointID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, ev := range s.events {
		if ev.EndpointID == endpointID {
			n++
		}
	}
	return n, nil
}

func (s *memoryStore) InsertEvent(_ context.Context, ev *db.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.ID = fmt.Sprintf("evt-%d", len(s.events)+1)
	ev.ReceivedAt = time.Now().UTC()
	copied := *ev
	copied.RawBody = append([]byte(nil), ev.RawBody...)
	s.events = append(s.events, &copied)
	return nil
}

func (s *memoryStore) InsertEventWithCap(_ context.Context, ev *db.Event, maxEvents int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, existing := range s.events {
		if existing.EndpointID == ev.EndpointID {
			count++
		}
	}
	if count >= maxEvents {
		return db.ErrSandboxEventCapReached
	}
	ev.ID = fmt.Sprintf("evt-%d", len(s.events)+1)
	ev.ReceivedAt = time.Now().UTC()
	copied := *ev
	copied.RawBody = append([]byte(nil), ev.RawBody...)
	s.events = append(s.events, &copied)
	return nil
}

func (s *memoryStore) UpdateEventDeliveryState(_ context.Context, eventID, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range s.events {
		if ev.ID == eventID {
			ev.DeliveryState = state
			return nil
		}
	}
	return db.ErrNotFound
}

type memoryLimiter struct {
	mu     sync.Mutex
	counts map[string]int
}

func newMemoryLimiter() *memoryLimiter {
	return &memoryLimiter{counts: make(map[string]int)}
}

func (l *memoryLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[key]++
	if l.counts[key] <= limit {
		return true, 0, nil
	}
	return false, int(window.Seconds()), nil
}

type memoryPublisher struct {
	mu     sync.Mutex
	events []db.EventSummary
}

func (p *memoryPublisher) PublishEvent(_ context.Context, _ string, summary db.EventSummary) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, summary)
	return nil
}

func setupRouter(h *Handler, wildcardDomain string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if wildcardDomain != "" {
		r.Use(WildcardSubdomainMiddleware(wildcardDomain, h))
	}
	r.Any("/in/:slug", h.Handle)
	r.Any("/in/:slug/*subpath", h.Handle)
	return r
}

func TestIngressPreservesExactRawBytes(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	ep := &db.Endpoint{
		ID:        "ep-sandbox-1",
		Slug:      "sb-rawtest",
		Name:      "Sandbox",
		IsSandbox: true,
		ExpiresAt: &exp,
	}
	store := newMemoryStore(ep)
	pub := &memoryPublisher{}
	h := NewHandler(store, newMemoryLimiter(), pub, 2*1024*1024, 7)
	router := setupRouter(h, "")

	t.Run("json_whitespace_and_key_order", func(t *testing.T) {
		raw := []byte("{  \"z_key\" : 1 ,\n  \"a_key\": [ true,  false ], \"nested\": { \"b\":2, \"a\":1 }  }\n")
		req := httptest.NewRequest(http.MethodPost, "/in/sb-rawtest/stripe/events?env=test&v=2", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Stripe-Signature", "t=123,v1=abc")
		req.Header.Set("Connection", "keep-alive, X-Custom-Hop")
		req.Header.Set("X-Custom-Hop", "should-be-stripped")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-HookTap-Event-Id") == "" {
			t.Fatalf("expected X-HookTap-Event-Id header")
		}
		if len(store.events) != 1 {
			t.Fatalf("expected 1 stored event, got %d", len(store.events))
		}
		ev := store.events[0]
		if !bytes.Equal(ev.RawBody, raw) {
			t.Fatalf("raw body mismatch:\ngot:  %q\nwant: %q", ev.RawBody, raw)
		}
		if ev.Subpath != "/stripe/events" {
			t.Fatalf("expected subpath /stripe/events, got %q", ev.Subpath)
		}
		if ev.QueryString != "env=test&v=2" {
			t.Fatalf("expected query env=test&v=2, got %q", ev.QueryString)
		}
		if _, exists := ev.Headers["Connection"]; exists {
			t.Fatalf("expected Connection hop-by-hop header to be stripped")
		}
		if _, exists := ev.Headers["X-Custom-Hop"]; exists {
			t.Fatalf("expected Connection-nominated header X-Custom-Hop to be stripped")
		}
		if len(pub.events) != 1 || pub.events[0].ID != ev.ID {
			t.Fatalf("expected SSE event published for %s", ev.ID)
		}
	})

	t.Run("arbitrary_binary_bytes", func(t *testing.T) {
		binaryPayload := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x80, 0xde, 0xad, 0xbe, 0xef, 0x00}
		req := httptest.NewRequest(http.MethodPost, "/in/sb-rawtest", bytes.NewReader(binaryPayload))
		req.Header.Set("Content-Type", "application/octet-stream")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		ev := store.events[len(store.events)-1]
		if !bytes.Equal(ev.RawBody, binaryPayload) {
			t.Fatalf("binary raw body mismatch: got %x, want %x", ev.RawBody, binaryPayload)
		}
	})
}

func TestIngressSandboxBodyLimit413(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	ep := &db.Endpoint{
		ID:        "ep-sandbox-413",
		Slug:      "sb-limit",
		Name:      "Sandbox Limit",
		IsSandbox: true,
		ExpiresAt: &exp,
	}
	store := newMemoryStore(ep)
	h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7)
	router := setupRouter(h, "")

	// 101 KB exceeds 100 KB sandbox limit
	oversized := bytes.Repeat([]byte("A"), 101*1024)
	req := httptest.NewRequest(http.MethodPost, "/in/sb-limit", bytes.NewReader(oversized))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Payload Too Large, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.events) != 0 {
		t.Fatalf("expected 0 persisted events on 413, got %d", len(store.events))
	}
}

func TestIngressSandboxRateLimit429(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	ep := &db.Endpoint{
		ID:        "ep-sandbox-rl",
		Slug:      "sb-rl",
		Name:      "Sandbox Rate Limit",
		IsSandbox: true,
		ExpiresAt: &exp,
	}
	store := newMemoryStore(ep)
	h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7)
	router := setupRouter(h, "")

	for i := 1; i <= SandboxRateLimitPerMin; i++ {
		req := httptest.NewRequest(http.MethodPost, "/in/sb-rl", bytes.NewReader([]byte(`{"ok":true}`)))
		req.RemoteAddr = "203.0.113.10:12345"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d/%d: expected 200, got %d", i, SandboxRateLimitPerMin, rec.Code)
		}
	}

	// 31st request within the minute must return 429 with Retry-After header.
	req := httptest.NewRequest(http.MethodPost, "/in/sb-rl", bytes.NewReader([]byte(`{"ok":true}`)))
	req.RemoteAddr = "203.0.113.10:12345"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests on 31st request, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}
}

func TestWildcardSubdomainMiddleware(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	ep := &db.Endpoint{
		ID:        "ep-wild-1",
		Slug:      "demo-sub",
		Name:      "Wildcard Demo",
		IsSandbox: true,
		ExpiresAt: &exp,
	}
	store := newMemoryStore(ep)
	h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7)
	router := setupRouter(h, "in.hooktap.dev")

	req := httptest.NewRequest(http.MethodPost, "http://demo-sub.in.hooktap.dev/webhooks/github?a=1", bytes.NewReader([]byte("hello")))
	req.Host = "demo-sub.in.hooktap.dev:8080"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 via wildcard subdomain, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.events) != 1 || store.events[0].Subpath != "/webhooks/github" {
		t.Fatalf("unexpected captured event via wildcard: %+v", store.events)
	}
}

type stubForwarder struct {
	fn func(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

func (f *stubForwarder) Forward(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
	return f.fn(ctx, endpointID, reqFrame)
}

func TestIngressUserEndpointTunnelForwarding(t *testing.T) {
	userID := "usr-1"
	ep202 := &db.Endpoint{
		ID:                "ep-user-1",
		UserID:            &userID,
		Slug:              "stripe-dev",
		Name:              "Stripe Dev",
		IsSandbox:         false,
		OfflineStatusCode: 202,
	}
	ep503 := &db.Endpoint{
		ID:                "ep-user-2",
		UserID:            &userID,
		Slug:              "strict-dev",
		Name:              "Strict Dev",
		IsSandbox:         false,
		OfflineStatusCode: 503,
	}

	t.Run("online_200_preserves_raw_bytes_and_headers", func(t *testing.T) {
		store := newMemoryStore(ep202)
		pub := &memoryPublisher{}
		var capturedReq tunnel.RequestFrame
		fwd := &stubForwarder{
			fn: func(_ context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				capturedReq = reqFrame
				if endpointID != ep202.ID {
					t.Fatalf("unexpected endpointID: %s", endpointID)
				}
				return &tunnel.ForwardResult{
					StatusCode:    http.StatusCreated,
					Headers:       map[string][]string{"Content-Type": {"application/json"}, "X-Local": {"yes"}},
					Body:          []byte(`{"received":true}`),
					DurationMS:    12,
					AttemptStatus: "success",
				}, nil
			},
		}
		h := NewHandler(store, newMemoryLimiter(), pub, 2*1024*1024, 7).WithTunnelForwarder(fwd, store)
		router := setupRouter(h, "")

		rawPayload := []byte(`{ "hello" : "world" }`)
		req := httptest.NewRequest(http.MethodPost, "/in/stripe-dev/test?a=1", bytes.NewReader(rawPayload))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201 from local target, got %d: %s", rec.Code, rec.Body.String())
		}
		if rec.Body.String() != `{"received":true}` {
			t.Fatalf("unexpected response body: %q", rec.Body.String())
		}
		if rec.Header().Get("X-Local") != "yes" || rec.Header().Get("X-HookTap-Event-Id") == "" {
			t.Fatalf("missing expected response headers: %v", rec.Header())
		}
		decodedReqBody, _ := base64.StdEncoding.DecodeString(capturedReq.BodyB64)
		if !bytes.Equal(decodedReqBody, rawPayload) {
			t.Fatalf("forwarded body mismatch: got %q want %q", decodedReqBody, rawPayload)
		}
		if store.events[0].DeliveryState != "delivered" {
			t.Fatalf("expected delivery_state=delivered, got %s", store.events[0].DeliveryState)
		}
	})

	t.Run("online_500_returns_local_status_and_marks_failed", func(t *testing.T) {
		store := newMemoryStore(ep202)
		fwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return &tunnel.ForwardResult{
					StatusCode:    http.StatusInternalServerError,
					Headers:       map[string][]string{"Content-Type": {"text/plain"}},
					Body:          []byte("boom"),
					AttemptStatus: "http_error",
				}, nil
			},
		}
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7).WithTunnelForwarder(fwd, store)
		router := setupRouter(h, "")

		req := httptest.NewRequest(http.MethodPost, "/in/stripe-dev", bytes.NewReader([]byte("x")))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "boom" {
			t.Fatalf("expected 500 boom, got %d %q", rec.Code, rec.Body.String())
		}
		if store.events[0].DeliveryState != "failed" {
			t.Fatalf("expected delivery_state=failed, got %s", store.events[0].DeliveryState)
		}
	})

	t.Run("timeout_returns_504_and_marks_failed", func(t *testing.T) {
		store := newMemoryStore(ep202)
		fwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return nil, tunnel.ErrForwardTimeout
			},
		}
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7).WithTunnelForwarder(fwd, store)
		router := setupRouter(h, "")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/stripe-dev", nil))
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("expected 504, got %d", rec.Code)
		}
		if store.events[0].DeliveryState != "failed" {
			t.Fatalf("expected delivery_state=failed, got %s", store.events[0].DeliveryState)
		}
	})

	t.Run("saturated_returns_503_with_retry_after", func(t *testing.T) {
		store := newMemoryStore(ep202)
		fwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return nil, tunnel.ErrTunnelSaturated
			},
		}
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7).WithTunnelForwarder(fwd, store)
		router := setupRouter(h, "")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/stripe-dev", nil))
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("expected 503 with Retry-After=1, got %d headers=%v", rec.Code, rec.Header())
		}
	})

	t.Run("local_error_returns_502", func(t *testing.T) {
		store := newMemoryStore(ep202)
		fwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return nil, errors.Join(tunnel.ErrLocalForwardFailed, errors.New("connection refused"))
			},
		}
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7).WithTunnelForwarder(fwd, store)
		router := setupRouter(h, "")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/stripe-dev", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
	})

	t.Run("offline_returns_configured_status_code_and_offline_header", func(t *testing.T) {
		store := newMemoryStore(ep202, ep503)
		fwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return nil, tunnel.ErrTunnelOffline
			},
		}
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7).WithTunnelForwarder(fwd, store)
		router := setupRouter(h, "")

		rec202 := httptest.NewRecorder()
		router.ServeHTTP(rec202, httptest.NewRequest(http.MethodPost, "/in/stripe-dev", nil))
		if rec202.Code != http.StatusAccepted || rec202.Header().Get("X-HookTap-Status") != "offline" {
			t.Fatalf("expected 202 with X-HookTap-Status=offline, got %d headers=%v", rec202.Code, rec202.Header())
		}

		rec503 := httptest.NewRecorder()
		router.ServeHTTP(rec503, httptest.NewRequest(http.MethodPost, "/in/strict-dev", nil))
		if rec503.Code != http.StatusServiceUnavailable || rec503.Header().Get("X-HookTap-Status") != "offline" {
			t.Fatalf("expected 503 with X-HookTap-Status=offline, got %d headers=%v", rec503.Code, rec503.Header())
		}
	})
}

type stubBuffer struct {
	mu     sync.Mutex
	pushed map[string][]string
}

func newStubBuffer() *stubBuffer {
	return &stubBuffer{pushed: make(map[string][]string)}
}

func (b *stubBuffer) Push(_ context.Context, endpointID, eventID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pushed[endpointID] = append(b.pushed[endpointID], eventID)
	return nil
}

func (b *stubBuffer) Pop(_ context.Context, _ string) (string, bool, error) { return "", false, nil }
func (b *stubBuffer) RequeueFront(_ context.Context, _, _ string) error     { return nil }
func (b *stubBuffer) Len(_ context.Context, epID string) (int64, error) {
	return int64(len(b.pushed[epID])), nil
}
func (b *stubBuffer) LenMap(_ context.Context, _ []string) (map[string]int64, error) { return nil, nil }

func TestIngressHMACVerificationAndOfflineBuffering(t *testing.T) {
	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("init cipher: %v", err)
	}
	secret := []byte("whsec_ingress_secret")
	encSecret, err := cipher.Encrypt(secret)
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}

	userID := "usr-hmac"
	epStripe := &db.Endpoint{
		ID:                  "ep-stripe",
		UserID:              &userID,
		Slug:                "stripe-hmac",
		Name:                "Stripe HMAC",
		IsSandbox:           false,
		OfflineStatusCode:   202,
		HMACProvider:        "stripe",
		EncryptedHMACSecret: encSecret,
	}

	store := newMemoryStore(epStripe)
	buf := newStubBuffer()
	offlineFwd := &stubForwarder{
		fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			return nil, tunnel.ErrTunnelOffline
		},
	}

	fixedNow := time.Unix(1700000500, 0).UTC()
	h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7).
		WithTunnelForwarder(offlineFwd, store).
		WithOfflineBuffer(buf).
		WithCipher(cipher).
		WithClock(func() time.Time { return fixedNow })
	router := setupRouter(h, "")

	rawBody := []byte("{  \"id\" : \"evt_123\" , \"amount\": 500 }\n")
	signedHdrs, hdrName, hdrVal, err := htmac.Sign("stripe", "", secret, nil, rawBody, fixedNow)
	if err != nil || signedHdrs == nil {
		t.Fatalf("sign stripe: %v", err)
	}

	// 1. Valid Stripe signature while offline -> hmac_verified=true, delivery_state=buffered, 202 + X-HookTap-Status: buffered.
	req := httptest.NewRequest(http.MethodPost, "/in/stripe-hmac/wh", bytes.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hdrName, hdrVal)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted || rec.Header().Get("X-HookTap-Status") != "buffered" {
		t.Fatalf("expected 202 + X-HookTap-Status=buffered, got %d headers=%v", rec.Code, rec.Header())
	}
	ev1 := store.events[0]
	if ev1.HMACVerified == nil || !*ev1.HMACVerified {
		t.Fatalf("expected hmac_verified=true, got %v", ev1.HMACVerified)
	}
	if ev1.DeliveryState != "buffered" {
		t.Fatalf("expected delivery_state=buffered, got %q", ev1.DeliveryState)
	}
	if len(buf.pushed[epStripe.ID]) != 1 || buf.pushed[epStripe.ID][0] != ev1.ID {
		t.Fatalf("expected event %s buffered, got %v", ev1.ID, buf.pushed[epStripe.ID])
	}

	// 2. Tampered 1-byte body -> hmac_verified=false.
	tampered := append([]byte(nil), rawBody...)
	tampered[len(tampered)-3] = '9'
	req2 := httptest.NewRequest(http.MethodPost, "/in/stripe-hmac/wh", bytes.NewReader(tampered))
	req2.Header.Set(hdrName, hdrVal)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)

	ev2 := store.events[1]
	if ev2.HMACVerified == nil || *ev2.HMACVerified {
		t.Fatalf("expected hmac_verified=false on tampered body, got %v", ev2.HMACVerified)
	}
}

func TestIngressRedactionAfterHMACPreservesLiveForward(t *testing.T) {
	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("init cipher: %v", err)
	}
	secret := []byte("whsec_redact_live")
	encSecret, err := cipher.Encrypt(secret)
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}

	userID := "usr-redact"
	ep := &db.Endpoint{
		ID:                  "ep-redact",
		UserID:              &userID,
		Slug:                "stripe-redact",
		Name:                "Stripe Redact",
		IsSandbox:           false,
		OfflineStatusCode:   202,
		HMACProvider:        "stripe",
		EncryptedHMACSecret: encSecret,
		RedactJSONPaths:     []string{"$.card.number", "$.password"},
	}

	store := newMemoryStore(ep)
	var forwardedFrame tunnel.RequestFrame
	fwd := &stubForwarder{
		fn: func(_ context.Context, _ string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			forwardedFrame = reqFrame
			return &tunnel.ForwardResult{
				StatusCode:    http.StatusOK,
				Headers:       map[string][]string{"Content-Type": {"application/json"}},
				Body:          []byte(`{"ok":true}`),
				AttemptStatus: "success",
			}, nil
		},
	}

	fixedNow := time.Unix(1730000100, 0).UTC()
	h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2*1024*1024, 7).
		WithTunnelForwarder(fwd, store).
		WithCipher(cipher).
		WithClock(func() time.Time { return fixedNow })
	router := setupRouter(h, "")

	rawBody := []byte(`{"card":{"number":"4242-4242-4242-4242","brand":"visa"},"password":"hunter2","url":"https://a.test/?x=1&y=2"}`)
	_, hdrName, hdrVal, err := htmac.Sign("stripe", "", secret, nil, rawBody, fixedNow)
	if err != nil {
		t.Fatalf("sign stripe: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/in/stripe-redact/wh", bytes.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hdrName, hdrVal)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	ev := store.events[0]
	if ev.HMACVerified == nil || !*ev.HMACVerified {
		t.Fatalf("expected hmac_verified=true (verified before redaction), got %v", ev.HMACVerified)
	}
	if !ev.IsRedacted {
		t.Fatalf("expected is_redacted=true")
	}
	storedStr := string(ev.RawBody)
	if strings.Contains(storedStr, "4242-4242-4242-4242") || strings.Contains(storedStr, "hunter2") {
		t.Fatalf("PII leaked into stored raw_body: %s", storedStr)
	}
	if !strings.Contains(storedStr, `"[REDACTED]"`) || !strings.Contains(storedStr, `"https://a.test/?x=1&y=2"`) {
		t.Fatalf("unexpected stored redacted body: %s", storedStr)
	}
	if ev.BodySizeBytes != len(ev.RawBody) {
		t.Fatalf("expected body_size_bytes=%d, got %d", len(ev.RawBody), ev.BodySizeBytes)
	}

	// Verify live tunnel received original unredacted rawBody so localhost HMAC verification succeeds.
	forwardedRaw, err := base64.StdEncoding.DecodeString(forwardedFrame.BodyB64)
	if err != nil {
		t.Fatalf("decode forwarded body_b64: %v", err)
	}
	if !bytes.Equal(forwardedRaw, rawBody) {
		t.Fatalf("expected live forward to receive original unredacted bytes, got %q", string(forwardedRaw))
	}
}

func TestIngressSandboxMasksSensitiveHeadersBeforeStorageAndSSE(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	sb := &db.Endpoint{
		ID:            "ep-sb-mask",
		Slug:          "sb-mask-test",
		Name:          "Sandbox Masking",
		IsSandbox:     true,
		MaskedHeaders: []string{"authorization", "cookie", "x-api-key"},
		ExpiresAt:     &exp,
	}
	store := newMemoryStore(sb)
	pub := &memoryPublisher{}
	h := NewHandler(store, newMemoryLimiter(), pub, 2<<20, 7)
	router := setupRouter(h, "")

	const (
		rawAuth   = "Bearer super_secret_sandbox_auth"
		rawCookie = "session=secret_cookie_val"
		rawAPIKey = "sk_live_sandbox_secret_key"
	)

	req := httptest.NewRequest(http.MethodPost, "/in/sb-mask-test", strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", rawAuth)
	req.Header.Set("Cookie", rawCookie)
	req.Header.Set("X-Api-Key", rawAPIKey)
	req.Header.Set("X-Benign", "visible-value")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sandbox ingress: got %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if len(store.events) != 1 || len(pub.events) != 1 {
		t.Fatalf("expected 1 stored event and 1 SSE summary, got db=%d sse=%d", len(store.events), len(pub.events))
	}

	ev := store.events[0]
	for _, hdr := range []string{"Authorization", "Cookie", "X-Api-Key"} {
		vals := ev.Headers[hdr]
		if len(vals) != 1 || vals[0] != "[MASKED]" {
			t.Fatalf("expected stored %s header to be [MASKED], got %v", hdr, vals)
		}
	}
	if vals := ev.Headers["X-Benign"]; len(vals) != 1 || vals[0] != "visible-value" {
		t.Fatalf("expected benign header preserved, got %v", vals)
	}

	evJSON, _ := json.Marshal(ev)
	sseJSON, _ := json.Marshal(pub.events[0])
	for _, rawSecret := range []string{rawAuth, rawCookie, rawAPIKey} {
		if strings.Contains(string(evJSON), rawSecret) {
			t.Fatalf("raw sandbox header %q leaked into stored event JSON: %s", rawSecret, string(evJSON))
		}
		if strings.Contains(string(sseJSON), rawSecret) {
			t.Fatalf("raw sandbox header %q leaked into published SSE summary: %s", rawSecret, string(sseJSON))
		}
	}
}

func TestIngressSandboxAtomicEventCapUnit(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	sb := &db.Endpoint{
		ID:        "ep-sb-cap",
		Slug:      "sb-cap-unit",
		Name:      "Sandbox Cap Unit",
		IsSandbox: true,
		ExpiresAt: &exp,
	}
	store := newMemoryStore(sb)
	pub := &memoryPublisher{}
	// Nil limiter so all 150 concurrent requests exercise the atomic cap insert directly.
	h := NewHandler(store, nil, pub, 2<<20, 7)
	router := setupRouter(h, "")

	const totalRequests = 150
	var okCount, capCount, otherCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(totalRequests)
	for i := 0; i < totalRequests; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/in/sb-cap-unit", strings.NewReader(fmt.Sprintf(`{"n":%d}`, idx)))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusTooManyRequests:
				capCount.Add(1)
			default:
				otherCount.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if okCount.Load() != SandboxMaxEvents || capCount.Load() != totalRequests-SandboxMaxEvents || otherCount.Load() != 0 {
		t.Fatalf("got 200=%d 429=%d other=%d, want 200=%d 429=%d other=0",
			okCount.Load(), capCount.Load(), otherCount.Load(), SandboxMaxEvents, totalRequests-SandboxMaxEvents)
	}
	if len(store.events) != SandboxMaxEvents {
		t.Fatalf("stored events = %d, want exact %d", len(store.events), SandboxMaxEvents)
	}
	if len(pub.events) != SandboxMaxEvents {
		t.Fatalf("published SSE events = %d, want exact %d", len(pub.events), SandboxMaxEvents)
	}
}
