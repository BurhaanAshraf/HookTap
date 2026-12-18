package sse

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
)

type stubEndpointLookup struct {
	ep  *db.Endpoint
	err error
}

func (s *stubEndpointLookup) GetEndpointByID(_ context.Context, _ string) (*db.Endpoint, error) {
	return s.ep, s.err
}

// TestSSEShutdownRejectsNewStreamsAndMapsErrors verifies H7 & L4 without requiring live Redis.
func TestSSEShutdownRejectsNewStreamsAndMapsErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("shutdown_returns_503", func(t *testing.T) {
		h := NewStreamHandler(&stubEndpointLookup{ep: &db.Endpoint{ID: "ep-1", IsSandbox: true}}, nil)
		h.Shutdown()
		h.Shutdown() // idempotent

		r := gin.New()
		r.GET("/api/v1/endpoints/:id/stream", h.Stream)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/ep-1/stream", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 after Shutdown(), got %d", w.Code)
		}
	})

	t.Run("invalid_uuid_vs_db_error", func(t *testing.T) {
		hInvalid := NewStreamHandler(&stubEndpointLookup{err: db.ErrInvalidID}, nil)
		r1 := gin.New()
		r1.GET("/api/v1/endpoints/:id/stream", hInvalid.Stream)
		w1 := httptest.NewRecorder()
		r1.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/bad-id/stream", nil))
		if w1.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on ErrInvalidID, got %d", w1.Code)
		}

		hOutage := NewStreamHandler(&stubEndpointLookup{err: context.DeadlineExceeded}, nil)
		r2 := gin.New()
		r2.GET("/api/v1/endpoints/:id/stream", hOutage.Stream)
		w2 := httptest.NewRecorder()
		r2.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/ep-1/stream", nil))
		if w2.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on real DB outage, got %d", w2.Code)
		}
	})
}
