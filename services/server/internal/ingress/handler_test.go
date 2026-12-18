package ingress

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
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
