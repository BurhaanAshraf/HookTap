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

func setupInternalRouter(secret string, nowFn func() time.Time, exec *Executor) *gin.Engine {
	r := gin.New()
	h := NewHandler(exec)
	g := r.Group("/internal/jobs", VerifyWebhookMiddleware(secret, nowFn, DefaultMaxWebhookBodyBytes))
	g.POST("/replay", h.Replay)
	g.POST("/burst", h.Burst)
	g.POST("/retention", h.Retention)
	return r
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
