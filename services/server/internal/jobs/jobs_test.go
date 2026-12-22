package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

func init() {
	gin.SetMode(gin.TestMode)
}

type fakeEventStore struct {
	mu          sync.Mutex
	endpoints   map[string]*db.Endpoint
	events      map[string]*db.Event
	attempts    []*db.DeliveryAttempt
	now         func() time.Time
}

func newFakeEventStore() *fakeEventStore {
	return &fakeEventStore{
		endpoints: make(map[string]*db.Endpoint),
		events:    make(map[string]*db.Event),
		now:       time.Now,
	}
}

func (s *fakeEventStore) addEndpoint(ep *db.Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endpoints[ep.ID] = ep
}

func (s *fakeEventStore) addEvent(ev *db.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events[ev.ID] = ev
}

func (s *fakeEventStore) GetEventByID(_ context.Context, id string) (*db.Event, *db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[id]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	ep, ok := s.endpoints[ev.EndpointID]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	evCopy := *ev
	epCopy := *ep
	return &evCopy, &epCopy, nil
}

func (s *fakeEventStore) InsertDeliveryAttempt(_ context.Context, a *db.DeliveryAttempt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *a
	cp.AttemptedAt = time.Now().UTC()
	s.attempts = append(s.attempts, &cp)
	return nil
}

func (s *fakeEventStore) DeleteExpiredEvents(_ context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	var deleted int64
	for id, ev := range s.events {
		if ev.ExpiresAt.Before(now) {
			delete(s.events, id)
			deleted++
		}
	}
	return deleted, nil
}

func (s *fakeEventStore) DeleteExpiredSandboxEndpoints(_ context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	var deleted int64
	for id, ep := range s.endpoints {
		if ep.IsSandbox && ep.ExpiresAt != nil && ep.ExpiresAt.Before(now) {
			delete(s.endpoints, id)
			deleted++
		}
	}
	return deleted, nil
}

func (s *fakeEventStore) attemptCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.attempts)
}

func (s *fakeEventStore) allAttempts() []*db.DeliveryAttempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*db.DeliveryAttempt, len(s.attempts))
	copy(out, s.attempts)
	return out
}

type fakeForwarder struct {
	online atomic.Bool
	fn     func(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

func (f *fakeForwarder) IsOnline(_ context.Context, _ string) bool {
	return f.online.Load()
}

func (f *fakeForwarder) Forward(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
	if f.fn != nil {
		return f.fn(ctx, endpointID, reqFrame)
	}
	return nil, tunnel.ErrTunnelOffline
}

func setupInternalRouterWithHandler(secret string, nowFn func() time.Time, h *Handler) *gin.Engine {
	r := gin.New()
	g := r.Group("/internal/jobs", VerifyWebhookMiddleware(secret, nowFn, DefaultMaxWebhookBodyBytes))
	g.POST("/replay", h.Replay)
	g.POST("/burst", h.Burst)
	g.POST("/retention", h.Retention)
	return r
}

func setupInternalRouter(secret string, nowFn func() time.Time, exec *Executor) *gin.Engine {
	return setupInternalRouterWithHandler(secret, nowFn, NewHandler(exec))
}

func burstClaimValue(m *MemoryStateStore, jobID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.burstIdem[burstIdemKey(jobID)]
}

func replayClaimValue(m *MemoryStateStore, jobID, eventID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.replayIdem[replayIdemKey(jobID, eventID)]
}

func signAndPost(router *gin.Engine, path, secret string, body []byte, ctx context.Context) *httptest.ResponseRecorder {
	ts, sig := SignWebhook(secret, time.Now().Unix(), body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	if ctx != nil {
		req = req.WithContext(ctx)
	}
	req.Header.Set(HeaderSchedulerTimestamp, ts)
	req.Header.Set(HeaderSchedulerSignature, sig)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func waitForJobStatus(t *testing.T, state *MemoryStateStore, jobID, wantStatus string, timeout time.Duration) *JobRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rec, err := state.GetJobRecord(context.Background(), jobID)
		if err == nil && rec != nil && rec.Status == wantStatus {
			return rec
		}
		time.Sleep(10 * time.Millisecond)
	}
	rec, err := state.GetJobRecord(context.Background(), jobID)
	t.Fatalf("timed out waiting for job %s to reach status=%q (last rec=%+v err=%v)", jobID, wantStatus, rec, err)
	return nil
}

func TestVerifyWebhookMiddlewareHMACAndSkew(t *testing.T) {
	fixedNow := time.Unix(1735000000, 0).UTC()
	clock := func() time.Time { return fixedNow }
	secret := "test-scheduler-webhook-secret"

	store := newFakeEventStore()
	exec := NewExecutor(store, store, nil, NewMemoryStateStore()).WithClock(clock)
	router := setupInternalRouter(secret, clock, exec)

	body := []byte(`{"trigger":"cron"}`)

	t.Run("valid_signature_succeeds", func(t *testing.T) {
		ts, sig := SignWebhook(secret, fixedNow.Unix(), body)
		req := httptest.NewRequest(http.MethodPost, "/internal/jobs/retention", bytes.NewReader(body))
		req.Header.Set(HeaderSchedulerTimestamp, ts)
		req.Header.Set(HeaderSchedulerSignature, sig)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("tampered_body_returns_401", func(t *testing.T) {
		ts, sig := SignWebhook(secret, fixedNow.Unix(), body)
		tampered := []byte(`{"trigger":"hack"}`)
		req := httptest.NewRequest(http.MethodPost, "/internal/jobs/retention", bytes.NewReader(tampered))
		req.Header.Set(HeaderSchedulerTimestamp, ts)
		req.Header.Set(HeaderSchedulerSignature, sig)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on tampered body, got %d", rec.Code)
		}
	})

	t.Run("stale_timestamp_older_than_5m_returns_401", func(t *testing.T) {
		oldTS := fixedNow.Add(-5*time.Minute - time.Second).Unix()
		ts, sig := SignWebhook(secret, oldTS, body)
		req := httptest.NewRequest(http.MethodPost, "/internal/jobs/retention", bytes.NewReader(body))
		req.Header.Set(HeaderSchedulerTimestamp, ts)
		req.Header.Set(HeaderSchedulerSignature, sig)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on stale timestamp, got %d", rec.Code)
		}
	})

	t.Run("future_timestamp_beyond_5m_returns_401", func(t *testing.T) {
		futureTS := fixedNow.Add(5*time.Minute + time.Second).Unix()
		ts, sig := SignWebhook(secret, futureTS, body)
		req := httptest.NewRequest(http.MethodPost, "/internal/jobs/retention", bytes.NewReader(body))
		req.Header.Set(HeaderSchedulerTimestamp, ts)
		req.Header.Set(HeaderSchedulerSignature, sig)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on far-future timestamp, got %d", rec.Code)
		}
	})

	t.Run("missing_headers_and_empty_secret_return_401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/internal/jobs/retention", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 without headers, got %d", rec.Code)
		}

		emptySecretRouter := setupInternalRouter("", clock, exec)
		ts, sig := SignWebhook("", fixedNow.Unix(), body)
		req2 := httptest.NewRequest(http.MethodPost, "/internal/jobs/retention", bytes.NewReader(body))
		req2.Header.Set(HeaderSchedulerTimestamp, ts)
		req2.Header.Set(HeaderSchedulerSignature, sig)
		rec2 := httptest.NewRecorder()
		emptySecretRouter.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when secret is empty, got %d", rec2.Code)
		}
	})
}

func TestReplayIdempotencyAndOfflineAttempt(t *testing.T) {
	now := time.Now().UTC()
	secret := "replay-secret"
	userID := "usr-1"

	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: "ep-1", UserID: &userID, Slug: "ep-1"})
	store.addEvent(&db.Event{
		ID:            "evt-1",
		EndpointID:    "ep-1",
		Method:        "POST",
		Headers:       map[string][]string{"Content-Type": {"application/json"}, "Content-Length": {"11"}},
		RawBody:       []byte(`{"a":"val"}`),
		DeliveryState: "delivered",
		ExpiresAt:     now.Add(time.Hour),
	})

	var forwards atomic.Int32
	fwd := &fakeForwarder{
		fn: func(_ context.Context, _ string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			forwards.Add(1)
			if reqFrame.TriggerType != TriggerScheduledReplay {
				t.Errorf("expected trigger_type=%s, got %s", TriggerScheduledReplay, reqFrame.TriggerType)
			}
			if _, hasCL := reqFrame.Headers["Content-Length"]; hasCL {
				t.Errorf("expected Content-Length stripped")
			}
			code := 200
			att := &db.DeliveryAttempt{
				EventID:            reqFrame.EventID,
				EndpointID:         "ep-1",
				TriggerType:        reqFrame.TriggerType,
				Status:             "success",
				ResponseStatusCode: &code,
				DurationMS:         12,
			}
			_ = store.InsertDeliveryAttempt(context.Background(), att)
			return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 12, AttemptStatus: "success", Attempt: att}, nil
		},
	}
	fwd.online.Store(true)

	state := NewMemoryStateStore()
	exec := NewExecutor(store, store, fwd, state)
	router := setupInternalRouter(secret, time.Now, exec)

	payload := []byte(`{"job_id":"job_idem_1","endpoint_id":"ep-1","event_ids":["evt-1"]}`)
	ts, sig := SignWebhook(secret, time.Now().Unix(), payload)

	// First delivery executes once.
	req1 := httptest.NewRequest(http.MethodPost, "/internal/jobs/replay", bytes.NewReader(payload))
	req1.Header.Set(HeaderSchedulerTimestamp, ts)
	req1.Header.Set(HeaderSchedulerSignature, sig)
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first replay expected 200, got %d body=%s", rec1.Code, rec1.Body.String())
	}

	// Second (duplicate) delivery skips evt-1 idempotently and still returns 200.
	req2 := httptest.NewRequest(http.MethodPost, "/internal/jobs/replay", bytes.NewReader(payload))
	req2.Header.Set(HeaderSchedulerTimestamp, ts)
	req2.Header.Set(HeaderSchedulerSignature, sig)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("duplicate replay expected 200, got %d body=%s", rec2.Code, rec2.Body.String())
	}

	var resp2 struct {
		Summary ReplayJobSummary `json:"summary"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal duplicate replay response: %v", err)
	}
	if forwards.Load() != 1 || resp2.Summary.SkippedDuplicate != 1 {
		t.Fatalf("expected 1 forward and 1 skipped_duplicate, got forwards=%d summary=%+v", forwards.Load(), resp2.Summary)
	}
	if store.events["evt-1"].DeliveryState != "delivered" {
		t.Fatalf("expected events.delivery_state untouched, got %q", store.events["evt-1"].DeliveryState)
	}

	// Offline scheduled replay records a tunnel_offline attempt row.
	fwd.online.Store(false)
	fwd.fn = func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
		return nil, tunnel.ErrTunnelOffline
	}
	offSummary, err := exec.ExecuteReplay(context.Background(), ReplayJobPayload{
		JobID:      "job_offline_1",
		EndpointID: "ep-1",
		EventIDs:   []string{"evt-1"},
	})
	if err != nil {
		t.Fatalf("offline replay execute: %v", err)
	}
	if offSummary.TunnelOffline != 1 {
		t.Fatalf("expected tunnel_offline=1, got %+v", offSummary)
	}
	attempts := store.allAttempts()
	last := attempts[len(attempts)-1]
	if last.TriggerType != TriggerScheduledReplay || last.Status != "tunnel_offline" {
		t.Fatalf("expected scheduled_replay/tunnel_offline attempt, got %+v", last)
	}
}

func TestScheduledReplayDelayedExecution(t *testing.T) {
	userID := "usr-sched"
	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: "ep-sched", UserID: &userID, Slug: "ep-sched"})
	store.addEvent(&db.Event{
		ID:            "evt-sched",
		EndpointID:    "ep-sched",
		Method:        "POST",
		Headers:       map[string][]string{"Content-Type": {"application/json"}},
		RawBody:       []byte(`{"delayed":true}`),
		DeliveryState: "delivered",
		ExpiresAt:     time.Now().Add(time.Hour),
	})

	deliveredCh := make(chan time.Time, 1)
	fwd := &fakeForwarder{
		fn: func(_ context.Context, _ string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			code := 200
			att := &db.DeliveryAttempt{
				EventID:            reqFrame.EventID,
				EndpointID:         "ep-sched",
				TriggerType:        reqFrame.TriggerType,
				Status:             "success",
				ResponseStatusCode: &code,
				DurationMS:         8,
			}
			_ = store.InsertDeliveryAttempt(context.Background(), att)
			deliveredCh <- time.Now()
			return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 8, AttemptStatus: "success", Attempt: att}, nil
		},
	}
	fwd.online.Store(true)

	state := NewMemoryStateStore()
	exec := NewExecutor(store, store, fwd, state)
	disp := dispatcher.NewMemoryDispatcher()
	worker := NewWorker(disp, exec, WorkerOptions{
		MaxConcurrentJobs: 4,
		PromoteInterval:   100 * time.Millisecond,
		PopTimeout:        100 * time.Millisecond,
	})
	worker.Start()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = worker.Shutdown(shutCtx)
	}()

	dispatchedAt := time.Now()
	payloadRaw, _ := json.Marshal(ReplayJobPayload{
		JobID:      "job_delay_3s",
		UserID:     userID,
		EndpointID: "ep-sched",
		EventIDs:   []string{"evt-sched"},
	})
	if _, err := disp.Dispatch(context.Background(), dispatcher.JobRequest{
		JobID:   "job_delay_3s",
		Type:    dispatcher.JobTypeReplay,
		RunAt:   dispatchedAt.Add(2 * time.Second),
		Payload: payloadRaw,
	}); err != nil {
		t.Fatalf("dispatch delayed replay: %v", err)
	}

	select {
	case executedAt := <-deliveredCh:
		elapsed := executedAt.Sub(dispatchedAt)
		if elapsed < 1800*time.Millisecond {
			t.Fatalf("delayed replay fired too early: %v", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for delayed replay execution")
	}

	attempts := store.allAttempts()
	if len(attempts) != 1 || attempts[0].TriggerType != TriggerScheduledReplay {
		t.Fatalf("expected 1 scheduled_replay attempt, got %+v", attempts)
	}
}

func TestBurstMetricsPreAcquiredLockDuplicateInFlightAndOfflineAbort(t *testing.T) {
	userID := "usr-burst"
	secret := "burst-secret"
	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: "ep-burst", UserID: &userID, Slug: "ep-burst"})
	store.addEvent(&db.Event{
		ID:            "evt-burst",
		EndpointID:    "ep-burst",
		Method:        "POST",
		Headers:       map[string][]string{"Content-Type": {"application/json"}},
		RawBody:       []byte(`{"id":"evt_burst"}`),
		DeliveryState: "delivered",
		ExpiresAt:     time.Now().Add(time.Hour),
	})

	var (
		inFlight      atomic.Int32
		maxInFlight   atomic.Int32
		seq           atomic.Int32
		firstStarted  = make(chan struct{})
		releaseGate   = make(chan struct{})
		startedOnce   sync.Once
	)
	fwd := &fakeForwarder{
		fn: func(_ context.Context, _ string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			startedOnce.Do(func() { close(firstStarted) })
			<-releaseGate
			defer inFlight.Add(-1)

			n := seq.Add(1)
			code := 200
			status := "success"
			if n%4 == 0 {
				code = 409
				status = "http_error"
			}
			att := &db.DeliveryAttempt{
				EventID:            reqFrame.EventID,
				EndpointID:         "ep-burst",
				TriggerType:        reqFrame.TriggerType,
				Status:             status,
				ResponseStatusCode: &code,
				DurationMS:         int(10 + n),
			}
			_ = store.InsertDeliveryAttempt(context.Background(), att)
			return &tunnel.ForwardResult{
				StatusCode:    code,
				DurationMS:    int(10 + n),
				AttemptStatus: status,
				Attempt:       att,
			}, nil
		},
	}
	fwd.online.Store(true)

	state := NewMemoryStateStore()
	exec := NewExecutor(store, store, fwd, state)
	router := setupInternalRouter(secret, time.Now, exec)

	// Pre-acquire burst lock as POST /api/v1/events/:id/burst does.
	acquired, err := state.AcquireBurstLock(context.Background(), "ep-burst", "job_burst_20", BurstLockTTL)
	if err != nil || !acquired {
		t.Fatalf("pre-acquire burst lock failed: acquired=%v err=%v", acquired, err)
	}

	payload := []byte(`{"job_id":"job_burst_20","user_id":"usr-burst","endpoint_id":"ep-burst","event_id":"evt-burst","count":20,"concurrency":5}`)
	ts, sig := SignWebhook(secret, time.Now().Unix(), payload)

	doneFirst := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/internal/jobs/burst", bytes.NewReader(payload))
		req.Header.Set(HeaderSchedulerTimestamp, ts)
		req.Header.Set(HeaderSchedulerSignature, sig)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		doneFirst <- rec
	}()

	<-firstStarted

	// 1. Duplicate callback arriving while burst is still in flight -> 200 { status: "running", duplicate: true }.
	reqDup := httptest.NewRequest(http.MethodPost, "/internal/jobs/burst", bytes.NewReader(payload))
	reqDup.Header.Set(HeaderSchedulerTimestamp, ts)
	reqDup.Header.Set(HeaderSchedulerSignature, sig)
	recDup := httptest.NewRecorder()
	router.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusOK {
		t.Fatalf("in-flight duplicate expected 200, got %d body=%s", recDup.Code, recDup.Body.String())
	}
	var dupResp struct {
		Status    string `json:"status"`
		Duplicate bool   `json:"duplicate"`
	}
	_ = json.Unmarshal(recDup.Body.Bytes(), &dupResp)
	if dupResp.Status != StatusRunning || !dupResp.Duplicate {
		t.Fatalf("expected status=running duplicate=true, got %+v", dupResp)
	}

	// 2. Different job_id targeting same endpoint while active -> 409 BURST_ALREADY_RUNNING.
	otherPayload := []byte(`{"job_id":"job_burst_other","endpoint_id":"ep-burst","event_id":"evt-burst","count":5,"concurrency":2}`)
	tsOther, sigOther := SignWebhook(secret, time.Now().Unix(), otherPayload)
	reqOther := httptest.NewRequest(http.MethodPost, "/internal/jobs/burst", bytes.NewReader(otherPayload))
	reqOther.Header.Set(HeaderSchedulerTimestamp, tsOther)
	reqOther.Header.Set(HeaderSchedulerSignature, sigOther)
	recOther := httptest.NewRecorder()
	router.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusConflict {
		t.Fatalf("expected 409 BURST_ALREADY_RUNNING, got %d body=%s", recOther.Code, recOther.Body.String())
	}

	// Release first burst to finish.
	close(releaseGate)
	rec1 := <-doneFirst
	if rec1.Code != http.StatusOK {
		t.Fatalf("first burst expected 200, got %d body=%s", rec1.Code, rec1.Body.String())
	}

	var firstResp struct {
		Status  string          `json:"status"`
		Summary BurstJobSummary `json:"summary"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &firstResp); err != nil {
		t.Fatalf("unmarshal burst response: %v", err)
	}
	if firstResp.Summary.Dispatched != 20 || firstResp.Summary.Succeeded != 15 || firstResp.Summary.HTTPError != 5 {
		t.Fatalf("unexpected burst summary: %+v", firstResp.Summary)
	}
	if firstResp.Summary.StatusCounts["200"] != 15 || firstResp.Summary.StatusCounts["409"] != 5 {
		t.Fatalf("unexpected status_counts: %+v", firstResp.Summary.StatusCounts)
	}
	if maxInFlight.Load() > 5 {
		t.Fatalf("burst exceeded concurrency=5, observed max=%d", maxInFlight.Load())
	}
	if store.attemptCount() != 20 {
		t.Fatalf("expected 20 burst_test attempts, got %d", store.attemptCount())
	}
	if state.HasBurstLock("ep-burst") {
		t.Fatalf("expected burst lock released after completion")
	}
	if state.LastRecordTTL("job_burst_20") != DefaultJobResultTTL {
		t.Fatalf("expected job:result TTL refreshed to %v, got %v", DefaultJobResultTTL, state.LastRecordTTL("job_burst_20"))
	}

	// 3. Duplicate callback after completion -> 200 with cached summary, zero extra forwards.
	reqAfter := httptest.NewRequest(http.MethodPost, "/internal/jobs/burst", bytes.NewReader(payload))
	reqAfter.Header.Set(HeaderSchedulerTimestamp, ts)
	reqAfter.Header.Set(HeaderSchedulerSignature, sig)
	recAfter := httptest.NewRecorder()
	router.ServeHTTP(recAfter, reqAfter)
	if recAfter.Code != http.StatusOK {
		t.Fatalf("post-complete duplicate expected 200, got %d", recAfter.Code)
	}
	var afterResp struct {
		Status    string           `json:"status"`
		Duplicate bool             `json:"duplicate"`
		Summary   *BurstJobSummary `json:"summary"`
	}
	_ = json.Unmarshal(recAfter.Body.Bytes(), &afterResp)
	if !afterResp.Duplicate || afterResp.Status != StatusCompleted || afterResp.Summary == nil || afterResp.Summary.Dispatched != 20 {
		t.Fatalf("expected duplicate completed cached summary, got %+v", afterResp)
	}
	if store.attemptCount() != 20 {
		t.Fatalf("duplicate callback must not fire extra forwards; attempts=%d", store.attemptCount())
	}
}

func TestRetentionWebhookDeletesExpiredOnly(t *testing.T) {
	now := time.Now().UTC()
	secret := "retention-secret"
	userID := "usr-ret"
	expiredAt := now.Add(-time.Hour)
	futureAt := now.Add(time.Hour)

	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: "ep-user", UserID: &userID, Slug: "user-ep", IsSandbox: false})
	store.addEndpoint(&db.Endpoint{ID: "ep-sb-old", Slug: "sb-old", IsSandbox: true, ExpiresAt: &expiredAt})
	store.addEndpoint(&db.Endpoint{ID: "ep-sb-new", Slug: "sb-new", IsSandbox: true, ExpiresAt: &futureAt})

	store.addEvent(&db.Event{ID: "evt-expired", EndpointID: "ep-user", ExpiresAt: expiredAt})
	store.addEvent(&db.Event{ID: "evt-valid", EndpointID: "ep-user", ExpiresAt: futureAt})

	exec := NewExecutor(store, store, nil, NewMemoryStateStore())
	router := setupInternalRouter(secret, time.Now, exec)

	body := []byte(`{}`)
	ts, sig := SignWebhook(secret, now.Unix(), body)
	req := httptest.NewRequest(http.MethodPost, "/internal/jobs/retention", bytes.NewReader(body))
	req.Header.Set(HeaderSchedulerTimestamp, ts)
	req.Header.Set(HeaderSchedulerSignature, sig)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var sum RetentionSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("unmarshal retention summary: %v", err)
	}
	if sum.DeletedEvents != 1 || sum.DeletedSandboxEndpoints != 1 {
		t.Fatalf("expected 1 deleted event & 1 deleted sandbox endpoint, got %+v", sum)
	}
	if _, exists := store.events["evt-expired"]; exists {
		t.Fatalf("expected evt-expired deleted")
	}
	if _, exists := store.events["evt-valid"]; !exists {
		t.Fatalf("expected evt-valid preserved")
	}
	if _, exists := store.endpoints["ep-sb-old"]; exists {
		t.Fatalf("expected expired sandbox deleted")
	}
	if _, exists := store.endpoints["ep-sb-new"]; !exists {
		t.Fatalf("expected unexpired sandbox preserved")
	}
}

func TestWorkerGracefulShutdownNoGoroutineLeaks(t *testing.T) {
	store := newFakeEventStore()
	exec := NewExecutor(store, store, nil, NewMemoryStateStore())
	disp := dispatcher.NewMemoryDispatcher()

	runtime.GC()
	before := runtime.NumGoroutine()

	worker := NewWorker(disp, exec, WorkerOptions{
		MaxConcurrentJobs: 4,
		PromoteInterval:   50 * time.Millisecond,
		PopTimeout:        50 * time.Millisecond,
		RetentionInterval: 50 * time.Millisecond,
	})
	worker.Start()

	time.Sleep(120 * time.Millisecond)

	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := worker.Shutdown(shutCtx); err != nil {
		t.Fatalf("worker shutdown failed: %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after Worker.Shutdown: before=%d after=%d", before, runtime.NumGoroutine())
}

func TestHandlerFastBurstAndReplaySync200(t *testing.T) {
	secret := "fast-sync-secret"
	userID := "usr-fast"
	epID := "ep-fast"

	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "fast-ep"})
	for _, evID := range []string{"evt-fast-1", "evt-fast-2"} {
		store.addEvent(&db.Event{
			ID:         evID,
			EndpointID: epID,
			Method:     http.MethodPost,
			Headers:    map[string][]string{"Content-Type": {"application/json"}},
			RawBody:    []byte(`{"fast":true}`),
			ExpiresAt:  time.Now().Add(time.Hour),
		})
	}

	var forwards atomic.Int32
	fwd := &fakeForwarder{
		fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			forwards.Add(1)
			return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 3, AttemptStatus: "success"}, nil
		},
	}
	fwd.online.Store(true)

	state := NewMemoryStateStore()
	exec := NewExecutor(store, store, fwd, state)
	h := NewHandler(exec).WithSyncWait(50 * time.Millisecond)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = h.Shutdown(shutCtx)
	}()
	router := setupInternalRouterWithHandler(secret, time.Now, h)

	// 1. Fast burst (< syncWait) returns 200 OK synchronously with full summary.
	burstBody := []byte(`{"job_id":"job_fast_burst","user_id":"usr-fast","endpoint_id":"ep-fast","event_id":"evt-fast-1","count":4,"concurrency":2}`)
	recBurst := signAndPost(router, "/internal/jobs/burst", secret, burstBody, context.Background())
	if recBurst.Code != http.StatusOK {
		t.Fatalf("fast burst expected 200, got %d body=%s", recBurst.Code, recBurst.Body.String())
	}
	var burstResp struct {
		JobID   string           `json:"job_id"`
		Status  string           `json:"status"`
		Summary *BurstJobSummary `json:"summary"`
	}
	if err := json.Unmarshal(recBurst.Body.Bytes(), &burstResp); err != nil {
		t.Fatalf("unmarshal fast burst response: %v", err)
	}
	if burstResp.JobID != "job_fast_burst" || burstResp.Status != StatusCompleted ||
		burstResp.Summary == nil || burstResp.Summary.Dispatched != 4 || burstResp.Summary.Succeeded != 4 {
		t.Fatalf("unexpected fast burst response: %+v summary=%+v", burstResp, burstResp.Summary)
	}
	if state.HasBurstLock(epID) {
		t.Fatalf("expected burst lock released after fast burst")
	}
	if got := burstClaimValue(state, "job_fast_burst"); got != "done" {
		t.Fatalf("expected idem:burst=done, got %q", got)
	}

	// 2. Fast replay (< syncWait) returns 200 OK synchronously with full summary.
	replayBody := []byte(`{"job_id":"job_fast_replay","user_id":"usr-fast","endpoint_id":"ep-fast","event_ids":["evt-fast-1","evt-fast-2"]}`)
	recReplay := signAndPost(router, "/internal/jobs/replay", secret, replayBody, context.Background())
	if recReplay.Code != http.StatusOK {
		t.Fatalf("fast replay expected 200, got %d body=%s", recReplay.Code, recReplay.Body.String())
	}
	var replayResp struct {
		Status  string            `json:"status"`
		Summary *ReplayJobSummary `json:"summary"`
	}
	if err := json.Unmarshal(recReplay.Body.Bytes(), &replayResp); err != nil {
		t.Fatalf("unmarshal fast replay response: %v", err)
	}
	if replayResp.Status != StatusCompleted || replayResp.Summary == nil ||
		replayResp.Summary.Dispatched != 2 || replayResp.Summary.Succeeded != 2 {
		t.Fatalf("unexpected fast replay response: %+v summary=%+v", replayResp, replayResp.Summary)
	}

	// 3. Normal tunnel-offline burst still completes with StatusCompleted and idem:burst="done".
	fwd.fn = func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
		return nil, tunnel.ErrTunnelOffline
	}
	offBody := []byte(`{"job_id":"job_offline_burst","user_id":"usr-fast","endpoint_id":"ep-fast","event_id":"evt-fast-1","count":4,"concurrency":1}`)
	recOff := signAndPost(router, "/internal/jobs/burst", secret, offBody, context.Background())
	if recOff.Code != http.StatusOK {
		t.Fatalf("offline burst expected 200, got %d body=%s", recOff.Code, recOff.Body.String())
	}
	offRec, err := state.GetJobRecord(context.Background(), "job_offline_burst")
	if err != nil || offRec.Status != StatusCompleted || offRec.CompletedAt == nil {
		t.Fatalf("expected offline burst to save StatusCompleted, got rec=%+v err=%v", offRec, err)
	}
	if got := burstClaimValue(state, "job_offline_burst"); got != "done" {
		t.Fatalf("expected offline burst idem:burst=done, got %q", got)
	}
}

func TestHandlerSlowBurstAsync202ClientDisconnectAndRetryIdempotency(t *testing.T) {
	secret := "slow-burst-secret"
	userID := "usr-slow"
	epID := "ep-slow"

	newEnv := func(syncWait time.Duration) (*fakeEventStore, *MemoryStateStore, *Handler, *gin.Engine, *fakeForwarder) {
		store := newFakeEventStore()
		store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "slow-ep"})
		store.addEvent(&db.Event{
			ID:         "evt-slow-1",
			EndpointID: epID,
			Method:     http.MethodPost,
			Headers:    map[string][]string{"Content-Type": {"application/json"}},
			RawBody:    []byte(`{"slow":true}`),
			ExpiresAt:  time.Now().Add(time.Hour),
		})
		fwd := &fakeForwarder{}
		fwd.online.Store(true)
		state := NewMemoryStateStore()
		exec := NewExecutor(store, store, fwd, state)
		h := NewHandler(exec).WithSyncWait(syncWait)
		router := setupInternalRouterWithHandler(secret, time.Now, h)
		return store, state, h, router, fwd
	}

	t.Run("slow_burst_202_and_retry_idempotency", func(t *testing.T) {
		_, state, h, router, fwd := newEnv(50 * time.Millisecond)
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = h.Shutdown(shutCtx)
		}()

		var (
			forwards     atomic.Int32
			firstStarted = make(chan struct{})
			releaseGate  = make(chan struct{})
			startOnce    sync.Once
		)
		fwd.fn = func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			startOnce.Do(func() { close(firstStarted) })
			select {
			case <-releaseGate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			forwards.Add(1)
			return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 15, AttemptStatus: "success"}, nil
		}

		// Pre-acquire burst lock just like POST /api/v1/events/:id/burst does.
		if ok, err := state.AcquireBurstLock(context.Background(), epID, "job_slow_burst_1", BurstLockTTL); err != nil || !ok {
			t.Fatalf("pre-acquire burst lock failed: ok=%v err=%v", ok, err)
		}

		payload := []byte(`{"job_id":"job_slow_burst_1","user_id":"usr-slow","endpoint_id":"ep-slow","event_id":"evt-slow-1","count":10,"concurrency":3}`)
		rec := signAndPost(router, "/internal/jobs/burst", secret, payload, context.Background())
		if rec.Code != http.StatusAccepted {
			t.Fatalf("slow burst expected 202 Accepted, got %d body=%s", rec.Code, rec.Body.String())
		}
		var accepted struct {
			JobID  string `json:"job_id"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &accepted); err != nil {
			t.Fatalf("unmarshal 202 body: %v", err)
		}
		if accepted.JobID != "job_slow_burst_1" || accepted.Status != StatusRunning {
			t.Fatalf("unexpected 202 body: %+v", accepted)
		}

		select {
		case <-firstStarted:
		case <-time.After(time.Second):
			t.Fatalf("background burst did not start")
		}
		if !state.HasBurstLock(epID) {
			t.Fatalf("expected burst lock held while background burst is running")
		}

		// Re-deliver callback while in-flight -> 200 { status: "running", duplicate: true }.
		recInFlight := signAndPost(router, "/internal/jobs/burst", secret, payload, context.Background())
		if recInFlight.Code != http.StatusOK {
			t.Fatalf("in-flight duplicate expected 200, got %d body=%s", recInFlight.Code, recInFlight.Body.String())
		}
		var inFlightResp struct {
			JobID     string `json:"job_id"`
			Status    string `json:"status"`
			Duplicate bool   `json:"duplicate"`
		}
		if err := json.Unmarshal(recInFlight.Body.Bytes(), &inFlightResp); err != nil {
			t.Fatalf("unmarshal in-flight duplicate response: %v", err)
		}
		if inFlightResp.JobID != "job_slow_burst_1" || inFlightResp.Status != StatusRunning || !inFlightResp.Duplicate {
			t.Fatalf("expected in-flight duplicate running, got %+v", inFlightResp)
		}

		// Allow background burst to complete all 10 copies.
		close(releaseGate)
		jobRec := waitForJobStatus(t, state, "job_slow_burst_1", StatusCompleted, 2*time.Second)
		if jobRec.CompletedAt == nil {
			t.Fatalf("expected CompletedAt set on completed burst record")
		}
		var storedSummary BurstJobSummary
		if err := json.Unmarshal(jobRec.Summary, &storedSummary); err != nil {
			t.Fatalf("unmarshal stored burst summary: %v", err)
		}
		if storedSummary.Dispatched != 10 || storedSummary.Succeeded != 10 || storedSummary.SkippedOffline != 0 {
			t.Fatalf("expected 10/10 copies completed in background, got %+v", storedSummary)
		}
		if forwards.Load() != 10 {
			t.Fatalf("expected exactly 10 forwards, got %d", forwards.Load())
		}
		if got := burstClaimValue(state, "job_slow_burst_1"); got != "done" {
			t.Fatalf("expected idem:burst=done after completion, got %q", got)
		}

		// Wait briefly for deferred ReleaseBurstLock to finish after SaveJobRecord/CompleteBurstJob.
		lockDeadline := time.Now().Add(time.Second)
		for state.HasBurstLock(epID) && time.Now().Before(lockDeadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if state.HasBurstLock(epID) {
			t.Fatalf("expected burst lock released after background completion")
		}

		// Re-deliver callback after completion -> 200 { status: "completed", duplicate: true, summary } with zero extra forwards.
		recAfter := signAndPost(router, "/internal/jobs/burst", secret, payload, context.Background())
		if recAfter.Code != http.StatusOK {
			t.Fatalf("post-completion duplicate expected 200, got %d body=%s", recAfter.Code, recAfter.Body.String())
		}
		var afterResp struct {
			JobID     string           `json:"job_id"`
			Status    string           `json:"status"`
			Duplicate bool             `json:"duplicate"`
			Summary   *BurstJobSummary `json:"summary"`
		}
		if err := json.Unmarshal(recAfter.Body.Bytes(), &afterResp); err != nil {
			t.Fatalf("unmarshal post-completion duplicate response: %v", err)
		}
		if !afterResp.Duplicate || afterResp.Status != StatusCompleted || afterResp.Summary == nil ||
			afterResp.Summary.Dispatched != 10 || afterResp.Summary.Succeeded != 10 {
			t.Fatalf("unexpected post-completion duplicate response: %+v summary=%+v", afterResp, afterResp.Summary)
		}
		if forwards.Load() != 10 {
			t.Fatalf("post-completion duplicate must not fire extra forwards; got %d", forwards.Load())
		}
	})

	t.Run("simulated_client_disconnect_before_sync_wait", func(t *testing.T) {
		_, state, h, router, fwd := newEnv(300 * time.Millisecond)
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = h.Shutdown(shutCtx)
		}()

		var (
			forwards     atomic.Int32
			firstStarted = make(chan struct{})
			releaseGate  = make(chan struct{})
			startOnce    sync.Once
		)
		fwd.fn = func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			startOnce.Do(func() { close(firstStarted) })
			select {
			case <-releaseGate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			forwards.Add(1)
			return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 5, AttemptStatus: "success"}, nil
		}

		reqCtx, reqCancel := context.WithCancel(context.Background())
		defer reqCancel()
		payload := []byte(`{"job_id":"job_client_drop_1","user_id":"usr-slow","endpoint_id":"ep-slow","event_id":"evt-slow-1","count":6,"concurrency":2}`)

		servedCh := make(chan time.Duration, 1)
		go func() {
			start := time.Now()
			_ = signAndPost(router, "/internal/jobs/burst", secret, payload, reqCtx)
			servedCh <- time.Since(start)
		}()

		select {
		case <-firstStarted:
		case <-time.After(time.Second):
			t.Fatalf("burst did not start")
		}

		// Simulate scheduler/client disconnecting before syncWait fires.
		reqCancel()

		select {
		case elapsed := <-servedCh:
			if elapsed >= 250*time.Millisecond {
				t.Fatalf("handler blocked after client disconnect: elapsed=%v (syncWait=300ms)", elapsed)
			}
		case <-time.After(time.Second):
			t.Fatalf("handler did not return promptly after client disconnect")
		}

		// Release work AFTER client disconnected; detached background execution must complete 100%.
		close(releaseGate)
		jobRec := waitForJobStatus(t, state, "job_client_drop_1", StatusCompleted, 2*time.Second)
		if forwards.Load() != 6 {
			t.Fatalf("expected all 6 copies completed after client disconnect, got %d", forwards.Load())
		}
		var sum BurstJobSummary
		if err := json.Unmarshal(jobRec.Summary, &sum); err != nil {
			t.Fatalf("unmarshal summary: %v", err)
		}
		if sum.Dispatched != 6 || sum.Succeeded != 6 {
			t.Fatalf("unexpected summary after client disconnect: %+v", sum)
		}
		if got := burstClaimValue(state, "job_client_drop_1"); got != "done" {
			t.Fatalf("expected idem:burst=done after background finish, got %q", got)
		}
		lockDeadline := time.Now().Add(time.Second)
		for state.HasBurstLock(epID) && time.Now().Before(lockDeadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if state.HasBurstLock(epID) {
			t.Fatalf("expected burst lock released after client-disconnect background completion")
		}
	})

	t.Run("empty_job_id_normalized_for_202", func(t *testing.T) {
		_, state, h, router, fwd := newEnv(30 * time.Millisecond)
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = h.Shutdown(shutCtx)
		}()

		releaseGate := make(chan struct{})
		fwd.fn = func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			select {
			case <-releaseGate:
				return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 4, AttemptStatus: "success"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		payload := []byte(`{"user_id":"usr-slow","endpoint_id":"ep-slow","event_id":"evt-slow-1","count":2,"concurrency":1}`)
		rec := signAndPost(router, "/internal/jobs/burst", secret, payload, context.Background())
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d body=%s", rec.Code, rec.Body.String())
		}
		var accepted struct {
			JobID  string `json:"job_id"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &accepted); err != nil {
			t.Fatalf("unmarshal 202 response: %v", err)
		}
		if accepted.JobID == "" || accepted.Status != StatusRunning {
			t.Fatalf("expected normalized non-empty job_id and status=running, got %+v", accepted)
		}

		close(releaseGate)
		waitForJobStatus(t, state, accepted.JobID, StatusCompleted, 2*time.Second)
	})

	t.Run("bounded_job_timeout_cancels_stalled_burst_cleanly", func(t *testing.T) {
		_, state, h, router, fwd := newEnv(30 * time.Millisecond)
		h.WithJobTimeout(80 * time.Millisecond)
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = h.Shutdown(shutCtx)
		}()

		fwd.fn = func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}

		payload := []byte(`{"job_id":"job_timeout_1","user_id":"usr-slow","endpoint_id":"ep-slow","event_id":"evt-slow-1","count":4,"concurrency":2}`)
		rec := signAndPost(router, "/internal/jobs/burst", secret, payload, context.Background())
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted before job timeout, got %d body=%s", rec.Code, rec.Body.String())
		}

		failedRec := waitForJobStatus(t, state, "job_timeout_1", StatusFailed, 2*time.Second)
		if failedRec.CompletedAt == nil {
			t.Fatalf("expected CompletedAt set after jobTimeout expiration")
		}
		if claim := burstClaimValue(state, "job_timeout_1"); claim != "" {
			t.Fatalf("expected idem:burst released on jobTimeout, got %q", claim)
		}
		lockDeadline := time.Now().Add(time.Second)
		for state.HasBurstLock(epID) && time.Now().Before(lockDeadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if state.HasBurstLock(epID) {
			t.Fatalf("expected burst lock released after jobTimeout")
		}
	})
}

func TestHandlerSlowBulkReplayAsync202AndRetryPreservesSummary(t *testing.T) {
	secret := "slow-replay-secret"
	userID := "usr-bulk"
	epID := "ep-bulk"

	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "bulk-ep"})
	eventIDs := make([]string, 0, 8)
	for i := 1; i <= 8; i++ {
		evID := "evt-bulk-" + string(rune('0'+i))
		eventIDs = append(eventIDs, evID)
		store.addEvent(&db.Event{
			ID:         evID,
			EndpointID: epID,
			Method:     http.MethodPost,
			Headers:    map[string][]string{"Content-Type": {"application/json"}},
			RawBody:    []byte(`{"bulk":true}`),
			ExpiresAt:  time.Now().Add(time.Hour),
		})
	}

	var (
		forwards     atomic.Int32
		firstStarted = make(chan struct{})
		releaseGate  = make(chan struct{})
		startOnce    sync.Once
	)
	fwd := &fakeForwarder{
		fn: func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			startOnce.Do(func() { close(firstStarted) })
			select {
			case <-releaseGate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			forwards.Add(1)
			return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 6, AttemptStatus: "success"}, nil
		},
	}
	fwd.online.Store(true)

	state := NewMemoryStateStore()
	exec := NewExecutor(store, store, fwd, state)
	h := NewHandler(exec).WithSyncWait(50 * time.Millisecond)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = h.Shutdown(shutCtx)
	}()
	router := setupInternalRouterWithHandler(secret, time.Now, h)

	payloadBytes, _ := json.Marshal(ReplayJobPayload{
		JobID:      "job_slow_replay_1",
		UserID:     userID,
		EndpointID: epID,
		EventIDs:   eventIDs,
	})

	rec := signAndPost(router, "/internal/jobs/replay", secret, payloadBytes, context.Background())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("slow bulk replay expected 202 Accepted, got %d body=%s", rec.Code, rec.Body.String())
	}
	var accepted struct {
		JobID  string `json:"job_id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &accepted); err != nil {
		t.Fatalf("unmarshal 202 replay response: %v", err)
	}
	if accepted.JobID != "job_slow_replay_1" || accepted.Status != StatusRunning {
		t.Fatalf("unexpected 202 replay response: %+v", accepted)
	}

	select {
	case <-firstStarted:
	case <-time.After(time.Second):
		t.Fatalf("background replay did not start")
	}

	close(releaseGate)
	completedRec := waitForJobStatus(t, state, "job_slow_replay_1", StatusCompleted, 2*time.Second)
	if forwards.Load() != 8 {
		t.Fatalf("expected 8 replay forwards, got %d", forwards.Load())
	}
	var initialSummary ReplayJobSummary
	if err := json.Unmarshal(completedRec.Summary, &initialSummary); err != nil {
		t.Fatalf("unmarshal initial replay summary: %v", err)
	}
	if initialSummary.Requested != 8 || initialSummary.Dispatched != 8 || initialSummary.Succeeded != 8 || initialSummary.SkippedDuplicate != 0 {
		t.Fatalf("unexpected initial completed replay summary: %+v", initialSummary)
	}

	// Retry callback skips all 8 events cleanly and MUST NOT overwrite completed job:result summary.
	recRetry := signAndPost(router, "/internal/jobs/replay", secret, payloadBytes, context.Background())
	if recRetry.Code != http.StatusOK {
		t.Fatalf("replay retry expected 200, got %d body=%s", recRetry.Code, recRetry.Body.String())
	}
	var retryResp struct {
		Status  string           `json:"status"`
		Summary ReplayJobSummary `json:"summary"`
	}
	if err := json.Unmarshal(recRetry.Body.Bytes(), &retryResp); err != nil {
		t.Fatalf("unmarshal replay retry response: %v", err)
	}
	if retryResp.Summary.SkippedDuplicate != 8 || retryResp.Summary.Dispatched != 0 {
		t.Fatalf("expected 8 skipped duplicates on retry, got %+v", retryResp.Summary)
	}
	if forwards.Load() != 8 {
		t.Fatalf("retry must not fire extra forwards; got %d", forwards.Load())
	}

	recAfterRetry, err := state.GetJobRecord(context.Background(), "job_slow_replay_1")
	if err != nil || recAfterRetry.Status != StatusCompleted {
		t.Fatalf("expected completed job record preserved after retry, got rec=%+v err=%v", recAfterRetry, err)
	}
	var preservedSummary ReplayJobSummary
	if err := json.Unmarshal(recAfterRetry.Summary, &preservedSummary); err != nil {
		t.Fatalf("unmarshal preserved replay summary: %v", err)
	}
	if preservedSummary.Dispatched != 8 || preservedSummary.Succeeded != 8 || preservedSummary.SkippedDuplicate != 0 {
		t.Fatalf("completed job:result summary was overwritten by retry: %+v", preservedSummary)
	}

	// Verify mid-replay cancellation does NOT claim or poison unattempted events as "done".
	t.Run("canceled_replay_does_not_claim_unattempted_events", func(t *testing.T) {
		cancelStore := newFakeEventStore()
		cancelStore.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "bulk-ep"})
		allIDs := make([]string, 0, 10)
		for i := 0; i < 10; i++ {
			evID := "evt-cancel-" + string(rune('a'+i))
			allIDs = append(allIDs, evID)
			cancelStore.addEvent(&db.Event{
				ID:         evID,
				EndpointID: epID,
				Method:     http.MethodPost,
				RawBody:    []byte(`{}`),
				ExpiresAt:  time.Now().Add(time.Hour),
			})
		}

		var (
			firstBatchReady = make(chan struct{})
			batchCount      atomic.Int32
			delivered       atomic.Int32
		)
		cancelFwd := &fakeForwarder{
			fn: func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				if batchCount.Add(1) == int32(BulkReplayConcurrency) {
					close(firstBatchReady)
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(2 * time.Second):
					delivered.Add(1)
					return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success"}, nil
				}
			},
		}
		cancelFwd.online.Store(true)

		cancelState := NewMemoryStateStore()
		cancelExec := NewExecutor(cancelStore, cancelStore, cancelFwd, cancelState)

		runCtx, runCancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, runErr := cancelExec.ExecuteReplay(runCtx, ReplayJobPayload{
				JobID:      "job_replay_cancel_1",
				UserID:     userID,
				EndpointID: epID,
				EventIDs:   allIDs,
			})
			errCh <- runErr
		}()

		select {
		case <-firstBatchReady:
		case <-time.After(time.Second):
			t.Fatalf("first replay batch did not start")
		}
		runCancel()

		if runErr := <-errCh; runErr == nil {
			t.Fatalf("expected ExecuteReplay to return context error on cancellation")
		}

		failedRec, rErr := cancelState.GetJobRecord(context.Background(), "job_replay_cancel_1")
		if rErr != nil || failedRec.Status != StatusFailed || failedRec.CompletedAt == nil {
			t.Fatalf("expected StatusFailed with CompletedAt on canceled replay, got rec=%+v err=%v", failedRec, rErr)
		}

		unclaimed := 0
		for _, id := range allIDs {
			if replayClaimValue(cancelState, "job_replay_cancel_1", id) == "" {
				unclaimed++
			}
		}
		if unclaimed == 0 {
			t.Fatalf("expected unattempted events to remain unclaimed after cancellation, got unclaimed=0")
		}

		// Retry on fresh context delivers all remaining unclaimed events cleanly.
		cancelFwd.fn = func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			delivered.Add(1)
			return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success"}, nil
		}
		retrySum, retryErr := cancelExec.ExecuteReplay(context.Background(), ReplayJobPayload{
			JobID:      "job_replay_cancel_1",
			UserID:     userID,
			EndpointID: epID,
			EventIDs:   allIDs,
		})
		if retryErr != nil {
			t.Fatalf("retry after canceled replay failed: %v", retryErr)
		}
		if retrySum.Succeeded != unclaimed || retrySum.SkippedDuplicate != len(allIDs)-unclaimed {
			t.Fatalf("expected retry to deliver %d remaining events and skip %d duplicates, got %+v",
				unclaimed, len(allIDs)-unclaimed, retrySum)
		}
		finalRec, fErr := cancelState.GetJobRecord(context.Background(), "job_replay_cancel_1")
		if fErr != nil || finalRec.Status != StatusCompleted {
			t.Fatalf("expected StatusCompleted after retry finished remaining events, got rec=%+v err=%v", finalRec, fErr)
		}
	})
}
