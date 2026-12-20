package handler_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
	"github.com/hooktap/hooktap/services/server/internal/handler"
	"github.com/hooktap/hooktap/services/server/internal/jobs"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
)

type errRateLimiter struct {
	err error
}

func (e errRateLimiter) Allow(context.Context, string, int, time.Duration) (bool, int, error) {
	return false, 0, e.err
}

type stubSandboxStore struct {
	created int
}

func (s *stubSandboxStore) CreateSandboxEndpoint(_ context.Context, slug, name string, expiresAt time.Time) (*db.Endpoint, error) {
	s.created++
	return &db.Endpoint{
		ID:            "sb-id-1",
		Slug:          slug,
		Name:          name,
		IsSandbox:     true,
		ExpiresAt:     &expiresAt,
		MaskedHeaders: []string{"authorization", "cookie", "x-api-key"},
	}, nil
}

func TestSandboxAndJobsFailClosedOnLimiterError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Cleanup(ratelimit.ResetErrorLogThrottle)

	failLim := errRateLimiter{err: errors.New("redis connection refused")}

	t.Run("sandbox_create_returns_503_on_limiter_error", func(t *testing.T) {
		sbStore := &stubSandboxStore{}
		sbH := handler.NewSandboxHandler(sbStore, failLim, "http://localhost:8080")
		r := gin.New()
		r.POST("/api/v1/sandbox", sbH.Create)

		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/sandbox", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("sandbox create on limiter error: got %d, want 503 (%s)", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatalf("expected Retry-After header on fail-closed 503")
		}
		if sbStore.created != 0 {
			t.Fatalf("expected 0 sandbox rows created when limiter fails closed, got %d", sbStore.created)
		}
	})

	t.Run("job_apis_return_503_on_limiter_error", func(t *testing.T) {
		store := newFullMemStore()
		u := &db.User{ID: "usr-j1", GitHubID: 99, GitHubHandle: "alice"}
		uid := u.ID
		store.endpoints["ep-j1"] = &db.Endpoint{
			ID:     "ep-j1",
			UserID: &uid,
			Slug:   "jobs-failclosed",
			Name:   "Jobs EP",
		}
		store.events["ev-j1"] = &db.Event{
			ID:         "ev-j1",
			EndpointID: "ep-j1",
			Method:     http.MethodPost,
			RawBody:    []byte(`{"ok":true}`),
			ExpiresAt:  time.Now().UTC().Add(time.Hour),
		}

		jobsH := handler.NewJobsHandler(
			store,
			&fakeOnlineTunnel{online: true},
			dispatcher.NewMemoryDispatcher(),
			jobs.NewMemoryStateStore(),
			failLim,
		)
		r := gin.New()
		r.Use(injectUserMiddleware(u))
		r.POST("/api/v1/events/:id/schedule-replay", jobsH.ScheduleReplay)
		r.POST("/api/v1/endpoints/:id/bulk-replay", jobsH.BulkReplay)
		r.POST("/api/v1/events/:id/burst", jobsH.Burst)

		routes := []struct {
			name string
			path string
			body string
		}{
			{"schedule_replay", "/api/v1/events/ev-j1/schedule-replay", `{"delay_sec":10}`},
			{"bulk_replay", "/api/v1/endpoints/ep-j1/bulk-replay", `{"event_ids":["ev-j1"]}`},
			{"burst", "/api/v1/events/ev-j1/burst", `{"count":5,"concurrency":2}`},
		}

		for _, tc := range routes {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("%s on limiter error: got %d, want 503 (%s)", tc.name, rec.Code, rec.Body.String())
				}
				if rec.Header().Get("Retry-After") == "" {
					t.Fatalf("%s: expected Retry-After header on 503", tc.name)
				}
			})
		}
	})
}
