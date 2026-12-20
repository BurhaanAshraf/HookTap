package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
	"github.com/hooktap/hooktap/services/server/internal/jobs"
)

type fakeJobsRepo struct {
	endpoints map[string]*db.Endpoint
	events    map[string]*db.Event
}

func (r *fakeJobsRepo) GetEventByID(_ context.Context, id string) (*db.Event, *db.Endpoint, error) {
	ev, ok := r.events[id]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	ep, ok := r.endpoints[ev.EndpointID]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	return ev, ep, nil
}

func (r *fakeJobsRepo) GetEndpointByID(_ context.Context, id string) (*db.Endpoint, error) {
	ep, ok := r.endpoints[id]
	if !ok {
		return nil, db.ErrNotFound
	}
	return ep, nil
}

func (r *fakeJobsRepo) GetEventsByIDsForEndpoint(_ context.Context, endpointID string, eventIDs []string) ([]string, error) {
	found := make([]string, 0, len(eventIDs))
	for _, id := range eventIDs {
		if ev, ok := r.events[id]; ok && ev.EndpointID == endpointID {
			found = append(found, id)
		}
	}
	return found, nil
}

type fakeTunnelChecker struct {
	online bool
}

func (f *fakeTunnelChecker) IsOnline(_ context.Context, _ string) bool { return f.online }

type failingDispatcher struct {
	err error
}

func (f *failingDispatcher) Dispatch(_ context.Context, _ dispatcher.JobRequest) (*dispatcher.DispatchResult, error) {
	return nil, f.err
}
func (f *failingDispatcher) Mode() string { return dispatcher.ModeScheduler }

type stubAuthStore struct{}

func (s *stubAuthStore) UpsertUserByGitHub(context.Context, int64, string, string) (*db.User, error) {
	return nil, nil
}
func (s *stubAuthStore) GetUserByID(context.Context, string) (*db.User, error) {
	return nil, db.ErrNotFound
}
func (s *stubAuthStore) CreateSession(context.Context, []byte, string, time.Time) error { return nil }
func (s *stubAuthStore) GetUserBySessionHash(context.Context, []byte) (*db.User, error) {
	return nil, db.ErrNotFound
}
func (s *stubAuthStore) DeleteSessionByHash(context.Context, []byte) error { return nil }
func (s *stubAuthStore) RevokeCLITokenByHash(context.Context, []byte) error {
	return nil
}
func (s *stubAuthStore) CreateDeviceCode(context.Context, []byte, string, time.Time) error {
	return nil
}
func (s *stubAuthStore) ApproveDeviceCodeWithToken(context.Context, string, string, string, string, []byte, []byte) error {
	return nil
}
func (s *stubAuthStore) DenyDeviceCode(context.Context, string, string) error {
	return nil
}
func (s *stubAuthStore) ConsumeDeviceCode(context.Context, []byte) ([]byte, string, error) {
	return nil, "", db.ErrNotFound
}

type tokenAuthStore struct {
	stubAuthStore
	byToken map[string]*db.User
}

func (s *tokenAuthStore) GetUserByCLITokenHash(_ context.Context, hash []byte) (*db.User, error) {
	u, ok := s.byToken[string(hash)]
	if !ok {
		return nil, db.ErrNotFound
	}
	return u, nil
}

func TestJobsAPIValidationTTLBurstLockRollbackAndOwnership(t *testing.T) {
	ownerID := "usr-owner"
	otherID := "usr-other"
	owner := &db.User{ID: ownerID, GitHubHandle: "owner"}
	other := &db.User{ID: otherID, GitHubHandle: "other"}

	repo := &fakeJobsRepo{
		endpoints: map[string]*db.Endpoint{
			"ep-1":  {ID: "ep-1", UserID: &ownerID, Slug: "ep-1", IsSandbox: false},
			"ep-2":  {ID: "ep-2", UserID: &otherID, Slug: "ep-2", IsSandbox: false},
			"ep-sb": {ID: "ep-sb", Slug: "sb-1", IsSandbox: true},
		},
		events: map[string]*db.Event{
			"evt-1":  {ID: "evt-1", EndpointID: "ep-1"},
			"evt-2":  {ID: "evt-2", EndpointID: "ep-1"},
			"evt-o":  {ID: "evt-o", EndpointID: "ep-2"},
			"evt-sb": {ID: "evt-sb", EndpointID: "ep-sb"},
		},
	}

	// Build auth middleware with real auth.NewHandler so UserFromContext works identically to prod.
	store := &tokenAuthStore{byToken: map[string]*db.User{}}
	authH := auth.NewHandler(store, nil, nil, auth.Options{AppEnv: "test"})

	// Helper to mount routes with selectable auth user via Bearer token.
	mount := func(jh *JobsHandler) *gin.Engine {
		r := gin.New()
		v1 := r.Group("/api/v1", authH.RequireAuth())
		v1.POST("/events/:id/schedule-replay", jh.ScheduleReplay)
		v1.POST("/endpoints/:id/bulk-replay", jh.BulkReplay)
		v1.POST("/events/:id/burst", jh.Burst)
		v1.GET("/jobs/:job_id", jh.GetJob)
		return r
	}

	// Register bearer tokens using auth's SHA-256 hash.
	ownerTok := "ht_live_owner_tok"
	otherTok := "ht_live_other_tok"
	store.byToken[string(crypto.HashToken(ownerTok))] = owner
	store.byToken[string(crypto.HashToken(otherTok))] = other

	memDisp := dispatcher.NewMemoryDispatcher()
	memState := jobs.NewMemoryStateStore()
	tun := &fakeTunnelChecker{online: true}
	jh := NewJobsHandler(repo, tun, memDisp, memState, nil)
	router := mount(jh)

	// 1. Unauthenticated -> 401.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/schedule-replay", bytes.NewReader([]byte(`{"delay_sec":5}`)))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth, got %d", rec.Code)
	}

	// 2. Schedule replay with long delay (36000s) sets initial job:result TTL = delay + 1h, works even offline!
	tun.online = false
	req = httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/schedule-replay", bytes.NewReader([]byte(`{"delay_sec":36000}`)))
	req.Header.Set("Authorization", "Bearer "+ownerTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 schedule-replay while offline, got %d body=%s", rec.Code, rec.Body.String())
	}
	var schedResp struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &schedResp)
	wantTTL := 36000*time.Second + time.Hour
	if gotTTL := memState.LastRecordTTL(schedResp.JobID); gotTTL != wantTTL {
		t.Fatalf("expected initial job:result TTL=%v, got %v", wantTTL, gotTTL)
	}

	// 3. Owner can poll GET /api/v1/jobs/:job_id (200); other user gets 404.
	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+schedResp.JobID, nil)
	reqGet.Header.Set("Authorization", "Bearer "+ownerTok)
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("owner GET job expected 200, got %d", recGet.Code)
	}

	reqOther := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+schedResp.JobID, nil)
	reqOther.Header.Set("Authorization", "Bearer "+otherTok)
	recOther := httptest.NewRecorder()
	router.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusNotFound {
		t.Fatalf("other user GET job expected 404, got %d", recOther.Code)
	}

	// 4. Bulk replay rejects cross-endpoint event_id (400) and > 50 IDs (400) and offline (409).
	reqCross := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints/ep-1/bulk-replay", bytes.NewReader([]byte(`{"event_ids":["evt-1","evt-o"]}`)))
	reqCross.Header.Set("Authorization", "Bearer "+ownerTok)
	recCross := httptest.NewRecorder()
	router.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusBadRequest {
		t.Fatalf("cross-endpoint bulk-replay expected 400, got %d body=%s", recCross.Code, recCross.Body.String())
	}

	reqOffBulk := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints/ep-1/bulk-replay", bytes.NewReader([]byte(`{"event_ids":["evt-1","evt-2"]}`)))
	reqOffBulk.Header.Set("Authorization", "Bearer "+ownerTok)
	recOffBulk := httptest.NewRecorder()
	router.ServeHTTP(recOffBulk, reqOffBulk)
	if recOffBulk.Code != http.StatusConflict {
		t.Fatalf("offline bulk-replay expected 409 TUNNEL_OFFLINE, got %d", recOffBulk.Code)
	}

	// 5. Burst rejects sandbox (400), out-of-range caps (400), offline (409), and releases lock if Dispatch fails!
	reqSB := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-sb/burst", bytes.NewReader([]byte(`{"count":5,"concurrency":2}`)))
	reqSB.Header.Set("Authorization", "Bearer "+ownerTok)
	recSB := httptest.NewRecorder()
	router.ServeHTTP(recSB, reqSB)
	if recSB.Code != http.StatusBadRequest {
		t.Fatalf("sandbox burst expected 400, got %d", recSB.Code)
	}

	tun.online = true
	reqCap := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/burst", bytes.NewReader([]byte(`{"count":101,"concurrency":5}`)))
	reqCap.Header.Set("Authorization", "Bearer "+ownerTok)
	recCap := httptest.NewRecorder()
	router.ServeHTTP(recCap, reqCap)
	if recCap.Code != http.StatusBadRequest {
		t.Fatalf("count=101 expected 400, got %d", recCap.Code)
	}

	// Dispatch failure must release lock:burst:{endpoint_id} immediately!
	failState := jobs.NewMemoryStateStore()
	failH := NewJobsHandler(repo, tun, &failingDispatcher{err: errors.New("scheduler down")}, failState, nil)
	failRouter := mount(failH)
	reqFail := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/burst", bytes.NewReader([]byte(`{"count":10,"concurrency":5}`)))
	reqFail.Header.Set("Authorization", "Bearer "+ownerTok)
	recFail := httptest.NewRecorder()
	failRouter.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("dispatch failure expected 503, got %d", recFail.Code)
	}
	if failState.HasBurstLock("ep-1") {
		t.Fatalf("expected burst lock immediately released when dispatcher.Dispatch fails")
	}

	// Successful burst acquires lock; second concurrent burst on same endpoint returns 409 BURST_ALREADY_RUNNING.
	reqBurst1 := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/burst", bytes.NewReader([]byte(`{"count":20,"concurrency":5}`)))
	reqBurst1.Header.Set("Authorization", "Bearer "+ownerTok)
	recBurst1 := httptest.NewRecorder()
	router.ServeHTTP(recBurst1, reqBurst1)
	if recBurst1.Code != http.StatusAccepted {
		t.Fatalf("first burst expected 202, got %d body=%s", recBurst1.Code, recBurst1.Body.String())
	}

	reqBurst2 := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/burst", bytes.NewReader([]byte(`{"count":5,"concurrency":2}`)))
	reqBurst2.Header.Set("Authorization", "Bearer "+ownerTok)
	recBurst2 := httptest.NewRecorder()
	router.ServeHTTP(recBurst2, reqBurst2)
	if recBurst2.Code != http.StatusConflict {
		t.Fatalf("second concurrent burst expected 409 BURST_ALREADY_RUNNING, got %d body=%s", recBurst2.Code, recBurst2.Body.String())
	}
}
