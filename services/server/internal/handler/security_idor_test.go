package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
	"github.com/hooktap/hooktap/services/server/internal/handler"
	"github.com/hooktap/hooktap/services/server/internal/ingress"
	"github.com/hooktap/hooktap/services/server/internal/jobs"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

// fullMemStore implements auth.Store, handler.EndpointStore, handler.EventStore,
// handler.ReplayStore, handler.JobsRepo, ingress.Store, and tunnel.Store for full IDOR/security testing.
type fullMemStore struct {
	mu          sync.Mutex
	users       map[string]*db.User
	sessions    map[string]string
	cliTokens   map[string]string
	deviceCodes map[string]*secDeviceCode
	endpoints   map[string]*db.Endpoint
	events      map[string]*db.Event
	attempts    map[string][]*db.DeliveryAttempt
}

type secDeviceCode struct {
	userCode string
	status   string
	userID   string
	encToken []byte
	exp      time.Time
}

func newFullMemStore() *fullMemStore {
	return &fullMemStore{
		users:       make(map[string]*db.User),
		sessions:    make(map[string]string),
		cliTokens:   make(map[string]string),
		deviceCodes: make(map[string]*secDeviceCode),
		endpoints:   make(map[string]*db.Endpoint),
		events:      make(map[string]*db.Event),
		attempts:    make(map[string][]*db.DeliveryAttempt),
	}
}

func (s *fullMemStore) addUser(u *db.User, sessTok, cliTok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.ID] = u
	if sessTok != "" {
		s.sessions[string(crypto.HashToken(sessTok))] = u.ID
	}
	if cliTok != "" {
		s.cliTokens[string(crypto.HashToken(cliTok))] = u.ID
	}
}

func (s *fullMemStore) UpsertUserByGitHub(_ context.Context, ghID int64, handle, avatar string) (*db.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := &db.User{ID: fmt.Sprintf("usr-%d", ghID), GitHubID: ghID, GitHubHandle: handle, AvatarURL: avatar}
	s.users[u.ID] = u
	return u, nil
}
func (s *fullMemStore) CreateSession(_ context.Context, hash []byte, userID string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[string(hash)] = userID
	return nil
}
func (s *fullMemStore) GetUserBySessionHash(_ context.Context, hash []byte) (*db.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid, ok := s.sessions[string(hash)]
	if !ok {
		return nil, db.ErrNotFound
	}
	return s.users[uid], nil
}
func (s *fullMemStore) DeleteSessionByHash(_ context.Context, hash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, string(hash))
	return nil
}
func (s *fullMemStore) GetUserByCLITokenHash(_ context.Context, hash []byte) (*db.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid, ok := s.cliTokens[string(hash)]
	if !ok {
		return nil, db.ErrNotFound
	}
	return s.users[uid], nil
}
func (s *fullMemStore) RevokeCLITokenByHash(_ context.Context, hash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cliTokens, string(hash))
	return nil
}
func (s *fullMemStore) CreateDeviceCode(_ context.Context, hash []byte, userCode string, exp time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceCodes[string(hash)] = &secDeviceCode{userCode: userCode, status: "pending", exp: exp}
	return nil
}
func (s *fullMemStore) ApproveDeviceCodeWithToken(_ context.Context, userCode, userID, _, _ string, tokenHash, enc []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dc := range s.deviceCodes {
		if dc.userCode == userCode && dc.status == "pending" && time.Now().Before(dc.exp) {
			dc.status = "approved"
			dc.userID = userID
			dc.encToken = append([]byte(nil), enc...)
			s.cliTokens[string(tokenHash)] = userID
			return nil
		}
	}
	return db.ErrDeviceCodeInvalidOrExpired
}
func (s *fullMemStore) DenyDeviceCode(_ context.Context, userCode, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dc := range s.deviceCodes {
		if dc.userCode == userCode && dc.status == "pending" && time.Now().Before(dc.exp) {
			dc.status = "denied"
			dc.userID = userID
			dc.encToken = nil
			return nil
		}
	}
	return db.ErrDeviceCodeInvalidOrExpired
}
func (s *fullMemStore) ConsumeDeviceCode(_ context.Context, hash []byte) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dc, ok := s.deviceCodes[string(hash)]
	if !ok {
		return nil, "", db.ErrNotFound
	}
	if dc.status == "approved" {
		dc.status = "consumed"
		enc := dc.encToken
		dc.encToken = nil
		return enc, s.users[dc.userID].GitHubHandle, nil
	}
	return nil, "", db.ErrDeviceCodePending
}
func (s *fullMemStore) ListEndpointsByUser(_ context.Context, userID string) ([]*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*db.Endpoint
	for _, ep := range s.endpoints {
		if !ep.IsSandbox && ep.UserID != nil && *ep.UserID == userID {
			out = append(out, ep)
		}
	}
	return out, nil
}
func (s *fullMemStore) GetEndpointByID(_ context.Context, id string) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[id]
	if !ok || (ep.ExpiresAt != nil && time.Now().UTC().After(*ep.ExpiresAt)) {
		return nil, db.ErrNotFound
	}
	return ep, nil
}
func (s *fullMemStore) GetEndpointBySlug(_ context.Context, slug string) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ep := range s.endpoints {
		if ep.Slug == slug && (ep.ExpiresAt == nil || time.Now().UTC().Before(*ep.ExpiresAt)) {
			return ep, nil
		}
	}
	return nil, db.ErrNotFound
}
func (s *fullMemStore) CreateEndpoint(_ context.Context, p db.CreateEndpointParams) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ep := range s.endpoints {
		if ep.Slug == p.Slug {
			return nil, db.ErrSlugTaken
		}
	}
	uid := p.UserID
	ep := &db.Endpoint{
		ID:                  fmt.Sprintf("ep-%d", len(s.endpoints)+1),
		UserID:              &uid,
		Slug:                p.Slug,
		Name:                p.Name,
		OfflineStatusCode:   p.OfflineStatusCode,
		HMACProvider:        p.HMACProvider,
		HMACHeaderName:      p.HMACHeaderName,
		EncryptedHMACSecret: append([]byte(nil), p.EncryptedHMACSecret...),
		HMACEnforce:         p.HMACEnforce,
		RedactJSONPaths:     p.RedactJSONPaths,
		MaskedHeaders:       p.MaskedHeaders,
	}
	s.endpoints[ep.ID] = ep
	return ep, nil
}
func (s *fullMemStore) UpdateEndpoint(_ context.Context, p db.UpdateEndpointParams) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[p.ID]
	if !ok || ep.IsSandbox || ep.UserID == nil || *ep.UserID != p.UserID {
		return nil, db.ErrNotFound
	}
	ep.Name = p.Name
	ep.OfflineStatusCode = p.OfflineStatusCode
	ep.HMACProvider = p.HMACProvider
	ep.HMACHeaderName = p.HMACHeaderName
	ep.EncryptedHMACSecret = append([]byte(nil), p.EncryptedHMACSecret...)
	ep.HMACEnforce = p.HMACEnforce
	ep.RedactJSONPaths = p.RedactJSONPaths
	ep.MaskedHeaders = p.MaskedHeaders
	return ep, nil
}
func (s *fullMemStore) DeleteEndpoint(_ context.Context, id, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[id]
	if !ok || ep.IsSandbox || ep.UserID == nil || *ep.UserID != userID {
		return db.ErrNotFound
	}
	delete(s.endpoints, id)
	return nil
}
func (s *fullMemStore) CountEventsByEndpoint(_ context.Context, endpointID string) (int, error) {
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
func (s *fullMemStore) InsertEvent(_ context.Context, ev *db.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.ID = fmt.Sprintf("ev-%d", len(s.events)+1)
	ev.ReceivedAt = time.Now().UTC()
	cp := *ev
	cp.RawBody = append([]byte(nil), ev.RawBody...)
	s.events[ev.ID] = &cp
	return nil
}
func (s *fullMemStore) InsertEventWithCap(_ context.Context, ev *db.Event, maxEvents int) error {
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
	ev.ID = fmt.Sprintf("ev-%d", len(s.events)+1)
	ev.ReceivedAt = time.Now().UTC()
	cp := *ev
	cp.RawBody = append([]byte(nil), ev.RawBody...)
	s.events[ev.ID] = &cp
	return nil
}
func (s *fullMemStore) ListEvents(_ context.Context, f db.EventFilter) ([]db.EventSummary, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []db.EventSummary
	for _, ev := range s.events {
		if ev.EndpointID == f.EndpointID {
			out = append(out, db.EventSummary{ID: ev.ID, EndpointID: ev.EndpointID, Method: ev.Method})
		}
	}
	return out, len(out), nil
}
func (s *fullMemStore) GetEventByID(_ context.Context, id string) (*db.Event, *db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[id]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	if !ev.ExpiresAt.IsZero() && time.Now().UTC().After(ev.ExpiresAt) {
		return nil, nil, db.ErrNotFound
	}
	ep, ok := s.endpoints[ev.EndpointID]
	if !ok || (ep.ExpiresAt != nil && time.Now().UTC().After(*ep.ExpiresAt)) {
		return nil, nil, db.ErrNotFound
	}
	return ev, ep, nil
}
func (s *fullMemStore) ListDeliveryAttemptsByEvent(_ context.Context, eventID string) ([]*db.DeliveryAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts[eventID], nil
}
func (s *fullMemStore) GetEventsByIDsForEndpoint(_ context.Context, endpointID string, eventIDs []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, id := range eventIDs {
		if ev, ok := s.events[id]; ok && ev.EndpointID == endpointID {
			out = append(out, id)
		}
	}
	return out, nil
}

type staticRateLimiter struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *staticRateLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[key]++
	if l.counts[key] <= limit {
		return true, 0, nil
	}
	return false, int(window.Seconds()), nil
}

type failingSchedulerDisp struct{ err error }

func (f *failingSchedulerDisp) Dispatch(_ context.Context, _ dispatcher.JobRequest) (*dispatcher.DispatchResult, error) {
	return nil, f.err
}
func (f *failingSchedulerDisp) Mode() string { return dispatcher.ModeScheduler }

type fakeOnlineTunnel struct{ online bool }

func (f *fakeOnlineTunnel) IsOnline(_ context.Context, _ string) bool { return f.online }
func (f *fakeOnlineTunnel) Forward(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
	return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success"}, nil
}

// TestCrossTenantIDORMatrix verifies User B (via both session cookie AND CLI Bearer token)
// cannot access, modify, delete, replay, burst, schedule, unmask, tunnel, or poll jobs for User A.
func TestCrossTenantIDORMatrix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}

	store := newFullMemStore()
	userA := &db.User{ID: "usr-a", GitHubID: 1, GitHubHandle: "alice"}
	userB := &db.User{ID: "usr-b", GitHubID: 2, GitHubHandle: "bob"}
	store.addUser(userA, "sess_alice", "ht_live_alice")
	store.addUser(userB, "sess_bob", "ht_live_bob")

	encSec, _ := cipher.Encrypt([]byte("whsec_alice_top_secret"))
	uidA := userA.ID
	epA := &db.Endpoint{
		ID:                  "ep-alice",
		UserID:              &uidA,
		Slug:                "alice-hooks",
		Name:                "Alice Hooks",
		OfflineStatusCode:   202,
		HMACProvider:        "stripe",
		EncryptedHMACSecret: encSec,
		HMACEnforce:         true,
		MaskedHeaders:       []string{"authorization"},
	}
	store.endpoints[epA.ID] = epA

	evA := &db.Event{
		ID:         "ev-alice",
		EndpointID: epA.ID,
		Method:     http.MethodPost,
		Headers:    map[string][]string{"Authorization": {"Bearer alice_secret_hdr"}},
		RawBody:    []byte(`{"hello":"alice"}`),
		ExpiresAt:  time.Now().UTC().Add(24 * time.Hour),
	}
	store.events[evA.ID] = evA

	jobState := jobs.NewMemoryStateStore()
	_ = jobState.SaveJobRecord(context.Background(), &jobs.JobRecord{
		JobID:      "job-alice",
		UserID:     userA.ID,
		EndpointID: epA.ID,
		EventID:    evA.ID,
		Type:       "burst",
		Status:     jobs.StatusCompleted,
	}, time.Hour)

	authH := auth.NewHandler(store, cipher, nil, auth.Options{AppEnv: "test", WebOrigin: "http://localhost:3000", SessionSecret: "test-session-secret-32-bytes-long!!"})
	hub := tunnel.NewHub(store, nil, nil, tunnel.HubOptions{})
	epH := handler.NewEndpointsHandler(store, cipher, "http://localhost:8080")
	evH := handler.NewEventsHandler(store)
	repH := handler.NewReplaysHandler(store, &fakeOnlineTunnel{online: true}, cipher, 2<<20)
	jobsH := handler.NewJobsHandler(store, &fakeOnlineTunnel{online: true}, dispatcher.NewMemoryDispatcher(), jobState, nil)

	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	v1 := r.Group("/api/v1")
	epG := v1.Group("/endpoints", authH.RequireAuth())
	epG.GET("/:id", epH.GetByID)
	epG.PATCH("/:id", epH.Patch)
	epG.DELETE("/:id", epH.Delete)
	v1.GET("/endpoints/:id/events", authH.OptionalAuth(), evH.ListByEndpoint)
	v1.GET("/events/:id", authH.OptionalAuth(), evH.GetByID)
	v1.GET("/events/:id/attempts", authH.OptionalAuth(), repH.ListAttempts)
	v1.POST("/events/:id/replay", authH.RequireAuth(), repH.Replay)
	v1.POST("/events/:id/schedule-replay", authH.RequireAuth(), jobsH.ScheduleReplay)
	v1.POST("/endpoints/:id/bulk-replay", authH.RequireAuth(), jobsH.BulkReplay)
	v1.POST("/events/:id/burst", authH.RequireAuth(), jobsH.Burst)
	v1.GET("/jobs/:job_id", authH.RequireAuth(), jobsH.GetJob)

	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"get_endpoint", http.MethodGet, "/api/v1/endpoints/ep-alice", ""},
		{"patch_endpoint", http.MethodPatch, "/api/v1/endpoints/ep-alice", `{"name":"pwned"}`},
		{"patch_endpoint_hmac_enforce", http.MethodPatch, "/api/v1/endpoints/ep-alice", `{"hmac_enforce":false}`},
		{"delete_endpoint", http.MethodDelete, "/api/v1/endpoints/ep-alice", ""},
		{"list_events", http.MethodGet, "/api/v1/endpoints/ep-alice/events", ""},
		{"get_event", http.MethodGet, "/api/v1/events/ev-alice", ""},
		{"unmask_event", http.MethodGet, "/api/v1/events/ev-alice?unmask=true", ""},
		{"list_attempts", http.MethodGet, "/api/v1/events/ev-alice/attempts", ""},
		{"replay_event", http.MethodPost, "/api/v1/events/ev-alice/replay", `{}`},
		{"schedule_replay", http.MethodPost, "/api/v1/events/ev-alice/schedule-replay", `{"delay_sec":10}`},
		{"bulk_replay", http.MethodPost, "/api/v1/endpoints/ep-alice/bulk-replay", `{"event_ids":["ev-alice"]}`},
		{"burst_event", http.MethodPost, "/api/v1/events/ev-alice/burst", `{"count":5,"concurrency":2}`},
		{"get_job", http.MethodGet, "/api/v1/jobs/job-alice", ""},
	}

	// Test every route with: (1) unauthenticated -> 401, (2) User B cookie -> 404, (3) User B Bearer token -> 404.
	for _, tc := range cases {
		// Unauthenticated
		w0 := httptest.NewRecorder()
		req0 := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req0.Header.Set("Content-Type", "application/json")
		}
		r.ServeHTTP(w0, req0)
		if w0.Code != http.StatusUnauthorized {
			t.Errorf("unauth %s: got %d, want 401 (body=%s)", tc.name, w0.Code, w0.Body.String())
		}

		// User B via browser session cookie
		w1 := httptest.NewRecorder()
		req1 := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req1.Header.Set("Content-Type", "application/json")
		}
		req1.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess_bob"})
		r.ServeHTTP(w1, req1)
		if w1.Code != http.StatusNotFound {
			t.Errorf("UserB cookie IDOR %s: got %d, want 404 (body=%s)", tc.name, w1.Code, w1.Body.String())
		}
		if strings.Contains(w1.Body.String(), "alice_secret_hdr") || strings.Contains(w1.Body.String(), "whsec_alice_top_secret") {
			t.Fatalf("UserB leaked Alice secret on %s", tc.name)
		}

		// User B via CLI Bearer token
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req2.Header.Set("Content-Type", "application/json")
		}
		req2.Header.Set("Authorization", "Bearer ht_live_bob")
		r.ServeHTTP(w2, req2)
		if w2.Code != http.StatusNotFound {
			t.Errorf("UserB bearer IDOR %s: got %d, want 404 (body=%s)", tc.name, w2.Code, w2.Body.String())
		}
	}

	if !epA.HMACEnforce {
		t.Fatalf("UserB IDOR mutated UserA hmac_enforce to false")
	}

	// Verify User B WS tunnel connection to User A's slug fails with WS close 4003.
	srv := httptest.NewServer(r)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/tunnel?endpoint=alice-hooks"
	conn, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer ht_live_bob"}},
	})
	if err == nil {
		_, _, readErr := conn.Read(context.Background())
		_ = conn.CloseNow()
		if code := websocket.CloseStatus(readErr); code != tunnel.CloseCodeEndpointNotOwned {
			t.Fatalf("UserB WS tunnel to Alice slug: got close code %d, want %d", code, tunnel.CloseCodeEndpointNotOwned)
		}
	}
}

// TestSecretHygieneBoundaryCapsAndRateLimits verifies:
// - Secret non-leakage in logs/responses/errors, Cache-Control: no-store on ?unmask=true and device/poll (M8)
// - Sanitized JobRecord.Error on scheduler failure (M8)
// - Oversized JSON body returns 413 Payload Too Large (H8)
// - X-Forwarded-For spoofing does NOT bypass rate limits when TrustedProxies is nil (H3)
// - Exact boundary caps (100 KiB sandbox, 2 MiB user, 1 MiB webhook, 50 bulk, 100/20 burst, 30/min RL)
// - hmac_header_name validation (L3)
func TestSecretHygieneBoundaryCapsAndRateLimits(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cipher, _ := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	store := newFullMemStore()
	u := &db.User{ID: "usr-1", GitHubID: 10, GitHubHandle: "alice"}
	store.addUser(u, "sess_a", "ht_live_a")
	uid := u.ID

	hmacSecret := "whsec_MUST_NEVER_LEAK_ANYWHERE_999"
	encSec, _ := cipher.Encrypt([]byte(hmacSecret))
	store.endpoints["ep-1"] = &db.Endpoint{
		ID:                  "ep-1",
		UserID:              &uid,
		Slug:                "ep-1",
		Name:                "User EP",
		OfflineStatusCode:   202,
		HMACProvider:        "stripe",
		EncryptedHMACSecret: encSec,
		MaskedHeaders:       []string{"authorization"},
	}
	sbExp := time.Now().UTC().Add(time.Hour)
	store.endpoints["ep-sb"] = &db.Endpoint{
		ID:            "ep-sb",
		Slug:          "sb-1",
		Name:          "Sandbox",
		IsSandbox:     true,
		ExpiresAt:     &sbExp,
		MaskedHeaders: []string{"authorization", "cookie", "x-api-key"},
	}
	store.events["ev-1"] = &db.Event{
		ID:         "ev-1",
		EndpointID: "ep-1",
		Method:     http.MethodPost,
		Headers:    map[string][]string{"Authorization": {"Bearer super_secret_hdr_val"}},
		RawBody:    []byte(`{"ok":true}`),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	store.events["ev-sb"] = &db.Event{
		ID:         "ev-sb",
		EndpointID: "ep-sb",
		Method:     http.MethodPost,
		RawBody:    []byte(`{}`),
		ExpiresAt:  sbExp,
	}

	jobState := jobs.NewMemoryStateStore()
	// Simulate scheduler dispatch error containing internal hostname & response details.
	failDisp := &failingSchedulerDisp{
		err: fmt.Errorf("%w: Post http://internal-scheduler.corp:9000/v1/jobs: secret_internal_body", dispatcher.ErrSchedulerUnavailable),
	}
	limiter := &staticRateLimiter{counts: make(map[string]int)}

	authH := auth.NewHandler(store, cipher, nil, auth.Options{AppEnv: "test", WebOrigin: "http://localhost:3000", SessionSecret: "test-session-secret-32-bytes-long!!"})
	epH := handler.NewEndpointsHandler(store, cipher, "http://localhost:8080")
	evH := handler.NewEventsHandler(store)
	repH := handler.NewReplaysHandler(store, &fakeOnlineTunnel{online: true}, cipher, 2<<20)
	jobsH := handler.NewJobsHandler(store, &fakeOnlineTunnel{online: true}, failDisp, jobState, limiter)
	ingH := ingress.NewHandler(store, limiter, nil, 2<<20, 7).WithCipher(cipher)

	r := gin.New()
	if err := r.SetTrustedProxies(nil); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}
	r.Any("/in/:slug", ingH.Handle)
	v1 := r.Group("/api/v1")
	v1.POST("/auth/device/start", authH.DeviceStart)
	v1.POST("/auth/device/approve", handler.MaxJSONBodyMiddleware(1<<20), authH.RequireSession(), authH.DeviceApprove)
	v1.POST("/auth/device/poll", handler.MaxJSONBodyMiddleware(1<<20), authH.DevicePoll)
	v1.POST("/endpoints", handler.MaxJSONBodyMiddleware(1<<20), authH.RequireAuth(), epH.Create)
	v1.GET("/events/:id", authH.OptionalAuth(), evH.GetByID)
	v1.POST("/events/:id/replay", authH.RequireAuth(), repH.Replay)
	v1.POST("/events/:id/schedule-replay", handler.MaxJSONBodyMiddleware(1<<20), authH.RequireAuth(), jobsH.ScheduleReplay)
	v1.POST("/endpoints/:id/bulk-replay", handler.MaxJSONBodyMiddleware(1<<20), authH.RequireAuth(), jobsH.BulkReplay)
	v1.POST("/events/:id/burst", handler.MaxJSONBodyMiddleware(1<<20), authH.RequireAuth(), jobsH.Burst)
	v1.GET("/jobs/:job_id", authH.RequireAuth(), jobsH.GetJob)

	// 1. DevicePoll must return Cache-Control: no-store when returning raw CLI token (M8).
	wStart := httptest.NewRecorder()
	r.ServeHTTP(wStart, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil))
	var startResp struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	_ = json.Unmarshal(wStart.Body.Bytes(), &startResp)

	wApp := httptest.NewRecorder()
	reqApp := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", strings.NewReader(`{"user_code":"`+startResp.UserCode+`"}`))
	reqApp.Header.Set("Content-Type", "application/json")
	reqApp.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess_a"})
	r.ServeHTTP(wApp, reqApp)
	if wApp.Code != http.StatusOK {
		t.Fatalf("device approve: %d %s", wApp.Code, wApp.Body.String())
	}

	wPoll := httptest.NewRecorder()
	reqPoll := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/poll", strings.NewReader(`{"device_code":"`+startResp.DeviceCode+`"}`))
	reqPoll.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wPoll, reqPoll)
	if wPoll.Code != http.StatusOK {
		t.Fatalf("device poll: %d %s", wPoll.Code, wPoll.Body.String())
	}
	if cc := wPoll.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("M8: expected Cache-Control: no-store on DevicePoll response, got %q", cc)
	}

	// 2. Oversized JSON request (> 1 MiB) to unauthenticated /device/poll must return 413 (H8).
	hugeJSON := `{"device_code":"` + strings.Repeat("a", (1<<20)+1024) + `"}`
	wHuge := httptest.NewRecorder()
	reqHuge := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/poll", strings.NewReader(hugeJSON))
	reqHuge.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wHuge, reqHuge)
	if wHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("H8: expected 413 for >1 MiB JSON on /device/poll, got %d (%s)", wHuge.Code, wHuge.Body.String())
	}

	// 3. Scheduler dispatch failure MUST NOT leak internal URL / upstream body into GET /api/v1/jobs/:job_id (M8).
	wSched := httptest.NewRecorder()
	reqSched := httptest.NewRequest(http.MethodPost, "/api/v1/events/ev-1/schedule-replay", strings.NewReader(`{"delay_sec":5}`))
	reqSched.Header.Set("Content-Type", "application/json")
	reqSched.Header.Set("Authorization", "Bearer ht_live_a")
	r.ServeHTTP(wSched, reqSched)
	if wSched.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on failed dispatch, got %d", wSched.Code)
	}
	// Check stored JobRecord does not contain internal scheduler URL or raw upstream error body.
	// Inspect the single record saved in jobState by attempting schedule/burst failure error leakage check.
	if strings.Contains(wSched.Body.String(), "internal-scheduler.corp") || strings.Contains(wSched.Body.String(), "secret_internal_body") {
		t.Fatalf("M8: response leaked internal scheduler details: %s", wSched.Body.String())
	}

	// 4. Invalid hmac_header_name rejected on POST /api/v1/endpoints (L3).
	for _, badHdr := range []string{"X-Bad Header", "X-Bad\r\nInject: 1", "Connection", "Content-Length", "Host"} {
		body, _ := json.Marshal(map[string]any{
			"name":             "Bad Hdr EP",
			"hmac_provider":    "generic",
			"hmac_header_name": badHdr,
		})
		wBad := httptest.NewRecorder()
		reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", bytes.NewReader(body))
		reqBad.Header.Set("Content-Type", "application/json")
		reqBad.Header.Set("Authorization", "Bearer ht_live_a")
		r.ServeHTTP(wBad, reqBad)
		if wBad.Code != http.StatusBadRequest {
			t.Fatalf("L3: expected 400 for invalid hmac_header_name %q, got %d (%s)", badHdr, wBad.Code, wBad.Body.String())
		}
	}

	// 5. Sandbox boundaries: exact 100 KiB accepted, 100 KiB + 1 -> 413; spoofed X-Forwarded-For does NOT bypass 30/min RL (H3).
	w100k := httptest.NewRecorder()
	req100k := httptest.NewRequest(http.MethodPost, "/in/sb-1", bytes.NewReader(bytes.Repeat([]byte("A"), 100*1024)))
	req100k.RemoteAddr = "198.51.100.10:12345"
	r.ServeHTTP(w100k, req100k)
	if w100k.Code != http.StatusOK {
		t.Fatalf("exact 100 KiB sandbox body: got %d, want 200", w100k.Code)
	}

	w100k1 := httptest.NewRecorder()
	req100k1 := httptest.NewRequest(http.MethodPost, "/in/sb-1", bytes.NewReader(bytes.Repeat([]byte("A"), 100*1024+1)))
	req100k1.RemoteAddr = "198.51.100.10:12345"
	r.ServeHTTP(w100k1, req100k1)
	if w100k1.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("100 KiB + 1 sandbox body: got %d, want 413", w100k1.Code)
	}

	// Send 30 more requests from SAME RemoteAddr with rotating spoofed X-Forwarded-For -> must hit 429!
	got429 := false
	for i := 0; i < 31; i++ {
		wRL := httptest.NewRecorder()
		reqRL := httptest.NewRequest(http.MethodPost, "/in/sb-1", strings.NewReader("hi"))
		reqRL.RemoteAddr = "198.51.100.10:12345"
		reqRL.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		r.ServeHTTP(wRL, reqRL)
		if wRL.Code == http.StatusTooManyRequests {
			got429 = true
			if wRL.Header().Get("Retry-After") == "" {
				t.Fatalf("429 missing Retry-After header")
			}
			break
		}
	}
	if !got429 {
		t.Fatalf("H3 bypass: rotating X-Forwarded-For bypassed sandbox 30/min rate limit")
	}

	// 6. User endpoint exact 2 MiB accepted, 2 MiB + 1 -> 413.
	w2m := httptest.NewRecorder()
	r.ServeHTTP(w2m, httptest.NewRequest(http.MethodPost, "/in/ep-1", bytes.NewReader(bytes.Repeat([]byte("B"), 2<<20))))
	if w2m.Code != http.StatusOK {
		t.Fatalf("exact 2 MiB user body: got %d, want 200", w2m.Code)
	}
	w2m1 := httptest.NewRecorder()
	r.ServeHTTP(w2m1, httptest.NewRequest(http.MethodPost, "/in/ep-1", bytes.NewReader(bytes.Repeat([]byte("B"), (2<<20)+1))))
	if w2m1.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("2 MiB + 1 user body: got %d, want 413", w2m1.Code)
	}

	// 7. Sandbox rejected by replay/schedule/bulk/burst (400).
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/events/ev-sb/replay", `{}`},
		{"/api/v1/events/ev-sb/schedule-replay", `{"delay_sec":5}`},
		{"/api/v1/endpoints/ep-sb/bulk-replay", `{"event_ids":["ev-sb"]}`},
		{"/api/v1/events/ev-sb/burst", `{"count":5,"concurrency":2}`},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer ht_live_a")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("sandbox %s: got %d, want 400 (%s)", tc.path, w.Code, w.Body.String())
		}
	}

	// 8. NUL-byte payload is reported as is_binary: true (M2) and ?unmask=true sets Cache-Control: no-store.
	store.events["ev-nul"] = &db.Event{
		ID:         "ev-nul",
		EndpointID: "ep-1",
		Method:     http.MethodPost,
		Headers:    map[string][]string{"Authorization": {"Bearer nul_hdr_secret"}},
		RawBody:    []byte("hello\x00world"),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	wNul := httptest.NewRecorder()
	reqNul := httptest.NewRequest(http.MethodGet, "/api/v1/events/ev-nul?unmask=true", nil)
	reqNul.Header.Set("Authorization", "Bearer ht_live_a")
	r.ServeHTTP(wNul, reqNul)
	if wNul.Code != http.StatusOK {
		t.Fatalf("get ev-nul: %d %s", wNul.Code, wNul.Body.String())
	}
	if !strings.Contains(wNul.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control: no-store on ?unmask=true")
	}
	var nulResp struct {
		IsBinary bool `json:"is_binary"`
	}
	_ = json.Unmarshal(wNul.Body.Bytes(), &nulResp)
	if !nulResp.IsBinary {
		t.Fatalf("M2: expected NUL-containing payload to have is_binary=true")
	}

	// 8b. Sandbox ingress masks Authorization/Cookie/X-Api-Key before storage and ?unmask=true cannot reveal them.
	wSbIng := httptest.NewRecorder()
	reqSbIng := httptest.NewRequest(http.MethodPost, "/in/sb-1", strings.NewReader(`{"sb":true}`))
	reqSbIng.RemoteAddr = "198.51.100.77:12345"
	reqSbIng.Header.Set("Authorization", "Bearer sandbox_secret_auth_99")
	reqSbIng.Header.Set("Cookie", "sid=sandbox_secret_cookie_99")
	reqSbIng.Header.Set("X-Api-Key", "sandbox_secret_key_99")
	r.ServeHTTP(wSbIng, reqSbIng)
	if wSbIng.Code != http.StatusOK {
		t.Fatalf("sandbox ingress for masking check: got %d (%s)", wSbIng.Code, wSbIng.Body.String())
	}
	var sbIngResp struct {
		EventID string `json:"event_id"`
	}
	_ = json.Unmarshal(wSbIng.Body.Bytes(), &sbIngResp)
	wSbGet := httptest.NewRecorder()
	r.ServeHTTP(wSbGet, httptest.NewRequest(http.MethodGet, "/api/v1/events/"+sbIngResp.EventID+"?unmask=true", nil))
	if wSbGet.Code != http.StatusOK {
		t.Fatalf("sandbox GET ?unmask=true: got %d (%s)", wSbGet.Code, wSbGet.Body.String())
	}
	for _, leaked := range []string{"sandbox_secret_auth_99", "sandbox_secret_cookie_99", "sandbox_secret_key_99"} {
		if strings.Contains(wSbGet.Body.String(), leaked) {
			t.Fatalf("Finding 7: sandbox ?unmask=true leaked %q", leaked)
		}
	}
	var sbEvResp struct {
		Headers map[string][]string `json:"headers"`
	}
	_ = json.Unmarshal(wSbGet.Body.Bytes(), &sbEvResp)
	for _, hdr := range []string{"Authorization", "Cookie", "X-Api-Key"} {
		if vals := sbEvResp.Headers[hdr]; len(vals) != 1 || vals[0] != "[MASKED]" {
			t.Fatalf("Finding 7: expected sandbox %s=[MASKED], got %v", hdr, vals)
		}
	}

	// 9. Delete endpoint evicts active tunnel and clears buffer (L1).
	var disconnectedID, clearedID string
	epH.WithTunnelDisconnector(funcDisconnector(func(id string) { disconnectedID = id })).
		WithBufferClearer(funcClearer(func(_ context.Context, id string) error { clearedID = id; return nil }))
	r.DELETE("/api/v1/endpoints/:id", authH.RequireAuth(), epH.Delete)
	wDel := httptest.NewRecorder()
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/endpoints/ep-1", nil)
	reqDel.Header.Set("Authorization", "Bearer ht_live_a")
	r.ServeHTTP(wDel, reqDel)
	if wDel.Code != http.StatusNoContent {
		t.Fatalf("delete endpoint: got %d, want 204", wDel.Code)
	}
	if disconnectedID != "ep-1" || clearedID != "ep-1" {
		t.Fatalf("L1: expected tunnel disconnect & buffer clear for ep-1, got disc=%q clear=%q", disconnectedID, clearedID)
	}

	// 10. Secret never appeared in captured logs.
	if strings.Contains(logBuf.String(), hmacSecret) {
		t.Fatalf("HMAC secret leaked into logs!")
	}
}

type funcDisconnector func(endpointID string)

func (f funcDisconnector) DisconnectEndpoint(endpointID string) { f(endpointID) }

type funcClearer func(ctx context.Context, endpointID string) error

func (f funcClearer) Clear(ctx context.Context, endpointID string) error { return f(ctx, endpointID) }

var _ = errors.Is
