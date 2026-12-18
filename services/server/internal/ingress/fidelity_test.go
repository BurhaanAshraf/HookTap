package ingress

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

// TestBinaryNullBytesInvalidUTF8AndGzipFidelity verifies Area 4:
// - Arbitrary binary payloads containing NUL bytes (\x00), invalid UTF-8 (0xff 0xfe 0x80),
//   and real gzipped bytes traverse ingress -> tunnel forwarder -> response with zero byte mutation.
// - RFC 9110 hop-by-hop headers + mixed-case "connection"-nominated headers are stripped (L2).
// - Invalid 1xx/out-of-range status codes from a rogue tunnel clamp to 502 Bad Gateway (L3).
// - Redis limiter/buffer/publisher errors degrade gracefully without 500s.
func TestBinaryNullBytesInvalidUTF8AndGzipFidelity(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Build a real gzipped payload and also embed raw NUL + invalid UTF-8 bytes in a second case.
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(`{"binary":"gzip-payload","seq":42}`))
	_ = zw.Close()

	payloads := []struct {
		name        string
		contentType string
		encoding    string
		data        []byte
	}{
		{
			name:        "null_bytes_and_invalid_utf8",
			contentType: "application/octet-stream",
			data:        []byte{0x00, 0x01, 'A', 0x00, 0xff, 0xfe, 0x80, 0x7f, '\r', '\n', 0x00},
		},
		{
			name:        "real_gzip_bytes",
			contentType: "application/json",
			encoding:    "gzip",
			data:        gzBuf.Bytes(),
		},
	}

	userID := "usr-bin"
	ep := &db.Endpoint{
		ID:                "ep-bin",
		UserID:            &userID,
		Slug:              "bin-ep",
		OfflineStatusCode: 202,
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore(ep)
			var forwardedBody []byte
			var forwardedHeaders map[string][]string

			fwd := &fidelityStubForwarder{
				fn: func(_ context.Context, _ string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
					dec, err := base64.StdEncoding.DecodeString(reqFrame.BodyB64)
					if err != nil {
						t.Fatalf("decode forwarded BodyB64: %v", err)
					}
					forwardedBody = dec
					forwardedHeaders = reqFrame.Headers
					return &tunnel.ForwardResult{
						StatusCode:    http.StatusOK,
						Headers:       map[string][]string{"Content-Encoding": {tc.encoding}, "Content-Type": {tc.contentType}},
						Body:          tc.data, // echo exact binary/gzip bytes back
						AttemptStatus: "success",
					}, nil
				},
			}

			h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).
				WithTunnelForwarder(fwd, store)
			r := setupRouter(h, "")

			req := httptest.NewRequest(http.MethodPost, "/in/bin-ep/raw?k=1", bytes.NewReader(tc.data))
			req.Header.Set("Content-Type", tc.contentType)
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			// Inject RFC 9110 hop-by-hop + Connection-nominated custom header
			req.Header.Set("Connection", "Keep-Alive, X-Drop-Me")
			req.Header.Set("Keep-Alive", "timeout=5")
			req.Header.Set("X-Drop-Me", "secret-hop")
			req.Header.Set("X-Keep-Me", "preserved")

			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("got HTTP %d, want 200 (body=%q)", w.Code, w.Body.String())
			}

			wantSum := sha256.Sum256(tc.data)
			if got := sha256.Sum256(forwardedBody); got != wantSum {
				t.Fatalf("forwarded body mutated: got sha256=%x want=%x", got, wantSum)
			}
			if got := sha256.Sum256(store.events[0].RawBody); got != wantSum {
				t.Fatalf("DB stored raw_body mutated: got sha256=%x want=%x", got, wantSum)
			}
			if got := sha256.Sum256(w.Body.Bytes()); got != wantSum {
				t.Fatalf("HTTP response body mutated: got sha256=%x want=%x", got, wantSum)
			}
			if _, leaked := forwardedHeaders["X-Drop-Me"]; leaked {
				t.Fatalf("Connection-nominated header X-Drop-Me leaked through ingress")
			}
			if _, leaked := forwardedHeaders["Keep-Alive"]; leaked {
				t.Fatalf("hop-by-hop Keep-Alive leaked through ingress")
			}
			if got := forwardedHeaders["X-Keep-Me"]; len(got) != 1 || got[0] != "preserved" {
				t.Fatalf("expected X-Keep-Me preserved, got %v", got)
			}
		})
	}
}

// TestStripHopByHopNonCanonicalConnectionHeader reproduces L2.
func TestStripHopByHopNonCanonicalConnectionHeader(t *testing.T) {
	// Non-canonical lowercase "connection" key in http.Header map literal.
	src := http.Header{
		"connection":        {"X-Custom-Hop, Te"},
		"x-custom-hop":      {"must-be-stripped"},
		"Transfer-Encoding": {"chunked"},
		"X-Keep":            {"ok"},
	}
	clean := StripHopByHopHeaders(src)
	if _, exists := clean["x-custom-hop"]; exists {
		t.Fatalf("L2: StripHopByHopHeaders missed non-canonical 'connection'-nominated header")
	}
	if _, exists := clean["connection"]; exists {
		t.Fatalf("L2: StripHopByHopHeaders missed lowercase 'connection' header")
	}
	if _, exists := clean["Transfer-Encoding"]; exists {
		t.Fatalf("expected Transfer-Encoding stripped")
	}
	if got := clean["X-Keep"]; len(got) != 1 || got[0] != "ok" {
		t.Fatalf("expected X-Keep preserved, got %v", got)
	}
}

// TestInvalid1xxAndOutOfRangeStatusClampedTo502 reproduces L3.
func TestInvalid1xxAndOutOfRangeStatusClampedTo502(t *testing.T) {
	userID := "usr-1xx"
	ep := &db.Endpoint{ID: "ep-1xx", UserID: &userID, Slug: "ep-1xx", OfflineStatusCode: 202}

	for _, badCode := range []int{0, 100, 101, 103, 600, 999} {
		store := newMemoryStore(ep)
		fwd := &fidelityStubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return &tunnel.ForwardResult{StatusCode: badCode, AttemptStatus: "http_error"}, nil
			},
		}
		h := NewHandler(store, nil, nil, 2<<20, 7).WithTunnelForwarder(fwd, store)
		r := setupRouter(h, "")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/in/ep-1xx", strings.NewReader("{}")))
		if w.Code != http.StatusBadGateway {
			t.Fatalf("L3: statusCode=%d returned HTTP %d, want 502 Bad Gateway", badCode, w.Code)
		}
	}
}

// TestRedisFailureResilienceDuringIngress verifies ingress still captures and responds cleanly
// when Redis limiter, offline buffer, and SSE publisher all return errors.
func TestRedisFailureResilienceDuringIngress(t *testing.T) {
	userID := "usr-redis-down"
	ep := &db.Endpoint{ID: "ep-rd", UserID: &userID, Slug: "rd-ep", OfflineStatusCode: 202}
	store := newMemoryStore(ep)

	fwd := &fidelityStubForwarder{
		fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			return nil, tunnel.ErrTunnelOffline
		},
	}

	h := NewHandler(store, failingRateLimiter{}, failingPublisher{}, 2<<20, 7).
		WithTunnelForwarder(fwd, store).
		WithOfflineBuffer(failingBufferStore{})
	r := setupRouter(h, "")

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/in/rd-ep", strings.NewReader(`{"x":1}`)))
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected graceful 202 offline fallback when Redis is down, got %d (%s)", w.Code, w.Body.String())
	}
	if w.Header().Get("X-HookTap-Status") != "offline" {
		t.Fatalf("expected X-HookTap-Status: offline when Redis buffer fails, got %q", w.Header().Get("X-HookTap-Status"))
	}
	var resp map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["status"] != "offline" || resp["event_id"] == "" {
		t.Fatalf("unexpected response body: %s", w.Body.String())
	}
}

type fidelityStubForwarder struct {
	fn func(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

func (f *fidelityStubForwarder) Forward(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
	return f.fn(ctx, endpointID, reqFrame)
}

type failingRateLimiter struct{}

func (failingRateLimiter) Allow(_ context.Context, _ string, _ int, _ time.Duration) (bool, int, error) {
	return false, 0, errors.New("redis connection refused")
}

type failingPublisher struct{}

func (failingPublisher) PublishEvent(_ context.Context, _ string, _ db.EventSummary) error {
	return errors.New("redis connection refused")
}

type failingBufferStore struct{}

func (failingBufferStore) Push(_ context.Context, _, _ string) error                   { return errors.New("redis down") }
func (failingBufferStore) Pop(_ context.Context, _ string) (string, bool, error)       { return "", false, errors.New("redis down") }
func (failingBufferStore) RequeueFront(_ context.Context, _, _ string) error           { return errors.New("redis down") }
func (failingBufferStore) Len(_ context.Context, _ string) (int64, error)              { return 0, errors.New("redis down") }
func (failingBufferStore) LenMap(_ context.Context, _ []string) (map[string]int64, error) { return nil, errors.New("redis down") }
