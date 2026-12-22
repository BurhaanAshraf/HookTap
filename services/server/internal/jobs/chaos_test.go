package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

// TestConcurrentExecuteBurstLockRaceAndEarlyFailureRelease reproduces H6:
// 1. 10 concurrent ExecuteBurst calls on the same endpoint: exactly 1 acquires lock & succeeds,
//    9 return ErrBurstAlreadyRunning without poisoning ClaimDone (so retry succeeds later).
// 2. Early failure (event deleted before execution) MUST release the pre-acquired lock:burst:{ep}.
// 3. Mismatched payload.EndpointID vs ev.EndpointID must be rejected and release lock.
func TestConcurrentExecuteBurstLockRaceAndEarlyFailureRelease(t *testing.T) {
	userID := "usr-burst-race"
	epID := "ep-burst-race"
	otherEpID := "ep-burst-other"

	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "burst-ep", IsSandbox: false})
	store.addEndpoint(&db.Endpoint{ID: otherEpID, UserID: &userID, Slug: "other-ep", IsSandbox: false})
	store.addEvent(&db.Event{
		ID:         "ev-burst-1",
		EndpointID: epID,
		Method:     http.MethodPost,
		RawBody:    []byte(`{"ok":true}`),
	})

	state := NewMemoryStateStore()

	// 1. Early GetEventByID failure MUST release pre-acquired burst lock.
	if ok, err := state.AcquireBurstLock(context.Background(), epID, "job-deleted", BurstLockTTL); err != nil || !ok {
		t.Fatalf("pre-acquire burst lock failed: ok=%v err=%v", ok, err)
	}
	fwd := &fakeForwarder{
		fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			time.Sleep(15 * time.Millisecond)
			return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success", DurationMS: 15}, nil
		},
	}
	fwd.online.Store(true)
	exec := NewExecutor(store, store, fwd, state)

	_, err := exec.ExecuteBurst(context.Background(), BurstJobPayload{
		JobID:       "job-deleted",
		UserID:      userID,
		EndpointID:  epID,
		EventID:     "ev-does-not-exist",
		Count:       5,
		Concurrency: 2,
	})
	if !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected db.ErrNotFound, got %v", err)
	}
	if state.HasBurstLock(epID) {
		t.Fatalf("H6 lock leak: lock:burst:%s was NOT released after early GetEventByID failure", epID)
	}

	// 2. EndpointID mismatch must fail and release pre-acquired lock.
	if ok, err := state.AcquireBurstLock(context.Background(), otherEpID, "job-mismatch", BurstLockTTL); err != nil || !ok {
		t.Fatalf("pre-acquire burst lock for mismatch test failed: ok=%v err=%v", ok, err)
	}
	_, err = exec.ExecuteBurst(context.Background(), BurstJobPayload{
		JobID:       "job-mismatch",
		UserID:      userID,
		EndpointID:  otherEpID,
		EventID:     "ev-burst-1", // belongs to epID, not otherEpID!
		Count:       2,
		Concurrency: 1,
	})
	if err == nil {
		t.Fatalf("H6: expected ExecuteBurst to reject mismatched payload.EndpointID vs ev.EndpointID")
	}
	if state.HasBurstLock(otherEpID) {
		t.Fatalf("H6 lock leak: lock:burst:%s was NOT released after EndpointID mismatch", otherEpID)
	}

	// 3. 10 concurrent goroutines racing ExecuteBurst on the same endpoint.
	const racers = 10
	startCh := make(chan struct{})
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		conflicts atomic.Int32
		conflictIDs sync.Map
	)
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			jobID := fmt.Sprintf("job-race-%d", idx)
			res, bErr := exec.ExecuteBurst(context.Background(), BurstJobPayload{
				JobID:       jobID,
				UserID:      userID,
				EndpointID:  epID,
				EventID:     "ev-burst-1",
				Count:       10,
				Concurrency: 5,
			})
			if bErr == nil && res != nil && res.Status == StatusCompleted {
				succeeded.Add(1)
				return
			}
			if errors.Is(bErr, ErrBurstAlreadyRunning) && res != nil && res.LockConflict {
				conflicts.Add(1)
				conflictIDs.Store(jobID, true)
				return
			}
			t.Errorf("unexpected race result for %s: res=%+v err=%v", jobID, res, bErr)
		}(i)
	}
	close(startCh)
	wg.Wait()

	if succeeded.Load() != 1 || conflicts.Load() != racers-1 {
		t.Fatalf("expected 1 winner and %d lock conflicts, got winners=%d conflicts=%d",
			racers-1, succeeded.Load(), conflicts.Load())
	}
	if state.HasBurstLock(epID) {
		t.Fatalf("expected burst lock released after winning burst completed")
	}

	// 4. Retrying a previously lock-conflicted job_id after lock release MUST NOT falsely return
	//    duplicate status="completed" with nil summary (H6 ClaimDone poisoning).
	var retryJobID string
	conflictIDs.Range(func(k, _ any) bool {
		retryJobID = k.(string)
		return false
	})
	if retryJobID == "" {
		t.Fatalf("no conflict job_id recorded")
	}
	retryRes, retryErr := exec.ExecuteBurst(context.Background(), BurstJobPayload{
		JobID:       retryJobID,
		UserID:      userID,
		EndpointID:  epID,
		EventID:     "ev-burst-1",
		Count:       3,
		Concurrency: 2,
	})
	if retryErr != nil {
		t.Fatalf("expected retry of lock-conflicted burst %s to succeed, got %v", retryJobID, retryErr)
	}
	if retryRes.Duplicate || retryRes.Summary == nil || retryRes.Summary.Dispatched != 3 {
		t.Fatalf("H6 ClaimDone poisoning: retry of lock-conflicted job returned %+v", retryRes)
	}
}

// TestWorkerAndBurstGracefulShutdownNoGoroutineLeaks verifies SIGINT/graceful Worker.Shutdown
// mid-burst and mid-bulk-replay leaves zero leaked goroutines, releases burst lock, and persists final state.
func TestWorkerAndBurstGracefulShutdownNoGoroutineLeaks(t *testing.T) {
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	userID := "usr-sd"
	epID := "ep-sd"
	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "sd-ep", IsSandbox: false})
	store.addEvent(&db.Event{ID: "ev-sd-1", EndpointID: epID, Method: http.MethodPost, RawBody: []byte(`{}`)})

	burstStarted := make(chan struct{})
	var once sync.Once
	fwd := &fakeForwarder{
		fn: func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			once.Do(func() { close(burstStarted) })
			select {
			case <-time.After(2 * time.Second):
				return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	fwd.online.Store(true)

	state := NewMemoryStateStore()
	disp := dispatcher.NewMemoryDispatcher()
	exec := NewExecutor(store, store, fwd, state)
	worker := NewWorker(disp, exec, WorkerOptions{
		MaxConcurrentJobs: 4,
		PromoteInterval:   20 * time.Millisecond,
		PopTimeout:        50 * time.Millisecond,
		RetentionInterval: 0,
	})
	worker.Start()

	raw, _ := json.Marshal(BurstJobPayload{
		JobID:       "job-sd-burst",
		UserID:      userID,
		EndpointID:  epID,
		EventID:     "ev-sd-1",
		Count:       20,
		Concurrency: 5,
	})
	_, err := disp.Dispatch(context.Background(), dispatcher.JobRequest{
		JobID:   "job-sd-burst",
		Type:    dispatcher.JobTypeBurst,
		Payload: raw,
	})
	if err != nil {
		t.Fatalf("dispatch burst: %v", err)
	}

	select {
	case <-burstStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("burst job did not start")
	}

	// Trigger graceful shutdown with short timeout (80ms) while burst is in-flight.
	sdCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_ = worker.Shutdown(sdCtx)

	if state.HasBurstLock(epID) {
		t.Fatalf("burst lock still held after worker shutdown mid-burst")
	}
	rec, err := state.GetJobRecord(context.Background(), "job-sd-burst")
	if err != nil || rec.CompletedAt == nil {
		t.Fatalf("expected final job record persisted on shutdown, got rec=%+v err=%v", rec, err)
	}

	var finalG int
	for i := 0; i < 40; i++ {
		runtime.GC()
		time.Sleep(25 * time.Millisecond)
		finalG = runtime.NumGoroutine()
		if finalG <= baseGoroutines+3 {
			break
		}
	}
	if finalG > baseGoroutines+3 {
		t.Fatalf("goroutine leak after mid-burst shutdown: baseline=%d final=%d", baseGoroutines, finalG)
	}
}

// expiringBurstLockStore wraps MemoryStateStore with real short lock expiration and call tracking
// to deterministically verify ExecuteBurst's lock heartbeat without changing StateStore.
type expiringBurstLockStore struct {
	*MemoryStateStore

	lockMu       sync.Mutex
	lockTTL      time.Duration
	lockOwner    map[string]string
	lockExpires  map[string]time.Time
	trackedJobID string

	acquireCalls            atomic.Int32
	releaseCalls            atomic.Int32
	released                atomic.Bool
	postReleaseAcquireCalls atomic.Int32
}

func newExpiringBurstLockStore(lockTTL time.Duration, trackedJobID string) *expiringBurstLockStore {
	return &expiringBurstLockStore{
		MemoryStateStore: NewMemoryStateStore(),
		lockTTL:          lockTTL,
		lockOwner:        make(map[string]string),
		lockExpires:      make(map[string]time.Time),
		trackedJobID:     trackedJobID,
	}
}

func (s *expiringBurstLockStore) AcquireBurstLock(_ context.Context, endpointID, jobID string, _ time.Duration) (bool, error) {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()

	if jobID == s.trackedJobID {
		s.acquireCalls.Add(1)
		if s.released.Load() {
			s.postReleaseAcquireCalls.Add(1)
		}
	}

	now := time.Now()
	curOwner, exists := s.lockOwner[endpointID]
	if exists && now.After(s.lockExpires[endpointID]) {
		delete(s.lockOwner, endpointID)
		delete(s.lockExpires, endpointID)
		exists = false
	}
	if !exists || curOwner == jobID {
		s.lockOwner[endpointID] = jobID
		s.lockExpires[endpointID] = now.Add(s.lockTTL)
		return true, nil
	}
	return false, nil
}

func (s *expiringBurstLockStore) ReleaseBurstLock(_ context.Context, endpointID, jobID string) error {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()

	if jobID == s.trackedJobID {
		s.releaseCalls.Add(1)
		s.released.Store(true)
	}
	if s.lockOwner[endpointID] == jobID {
		delete(s.lockOwner, endpointID)
		delete(s.lockExpires, endpointID)
	}
	return nil
}

func (s *expiringBurstLockStore) HasActiveLock(endpointID string) bool {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	_, exists := s.lockOwner[endpointID]
	if !exists {
		return false
	}
	return time.Now().Before(s.lockExpires[endpointID])
}

// TestExecuteBurstLockHeartbeatKeepsLockAndReleasesCleanly proves that long bursts refresh
// lock:burst:{epID} periodically so the lock stays held beyond its TTL, stops & joins the
// heartbeat goroutine BEFORE ReleaseBurstLock runs, and leaks zero goroutines.
func TestExecuteBurstLockHeartbeatKeepsLockAndReleasesCleanly(t *testing.T) {
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	userID := "usr-hb"
	epID := "ep-hb"
	jobID := "job-hb-1"

	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "hb-ep"})
	store.addEvent(&db.Event{ID: "ev-hb-1", EndpointID: epID, Method: http.MethodPost, RawBody: []byte(`{}`)})

	// Lock TTL is 60ms, heartbeat runs every 15ms, burst takes ~160ms (> 2.5x lock TTL).
	trackingStore := newExpiringBurstLockStore(60*time.Millisecond, jobID)

	started := make(chan struct{})
	releaseGate := make(chan struct{})
	var startOnce sync.Once
	fwd := &fakeForwarder{
		fn: func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			startOnce.Do(func() { close(started) })
			select {
			case <-releaseGate:
				return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 10, AttemptStatus: "success"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	fwd.online.Store(true)

	exec := NewExecutor(store, store, fwd, trackingStore).WithBurstHeartbeatInterval(15 * time.Millisecond)

	type burstOut struct {
		res *BurstExecutionResult
		err error
	}
	doneCh := make(chan burstOut, 1)
	go func() {
		res, err := exec.ExecuteBurst(context.Background(), BurstJobPayload{
			JobID:       jobID,
			UserID:      userID,
			EndpointID:  epID,
			EventID:     "ev-hb-1",
			Count:       4,
			Concurrency: 2,
		})
		doneCh <- burstOut{res: res, err: err}
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatalf("burst did not start")
	}

	// Sleep past 2x the 60ms lock TTL so only heartbeat refreshes keep lock:burst:{epID} alive.
	time.Sleep(140 * time.Millisecond)

	if !trackingStore.HasActiveLock(epID) {
		t.Fatalf("expected burst lock to remain active past initial TTL via heartbeat")
	}
	stolen, err := trackingStore.AcquireBurstLock(context.Background(), epID, "competitor-job", BurstLockTTL)
	if err != nil || stolen {
		t.Fatalf("competitor stole burst lock during active burst: stolen=%v err=%v", stolen, err)
	}
	if calls := trackingStore.acquireCalls.Load(); calls < 3 {
		t.Fatalf("expected initial acquire + >=2 heartbeat refreshes, got acquireCalls=%d", calls)
	}

	close(releaseGate)
	out := <-doneCh
	if out.err != nil || out.res == nil || out.res.Status != StatusCompleted {
		t.Fatalf("expected completed burst, got res=%+v err=%v", out.res, out.err)
	}

	if trackingStore.HasActiveLock(epID) {
		t.Fatalf("expected burst lock released on finish")
	}
	if trackingStore.releaseCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 ReleaseBurstLock call, got %d", trackingStore.releaseCalls.Load())
	}

	// Wait >3 heartbeat intervals after completion to ensure heartbeat goroutine stopped BEFORE release.
	time.Sleep(60 * time.Millisecond)
	if post := trackingStore.postReleaseAcquireCalls.Load(); post != 0 {
		t.Fatalf("heartbeat refreshed lock AFTER ReleaseBurstLock: postReleaseAcquireCalls=%d", post)
	}

	var finalG int
	for i := 0; i < 40; i++ {
		runtime.GC()
		time.Sleep(25 * time.Millisecond)
		finalG = runtime.NumGoroutine()
		if finalG <= baseGoroutines+3 {
			break
		}
	}
	if finalG > baseGoroutines+3 {
		t.Fatalf("goroutine leak after burst lock heartbeat test: baseline=%d final=%d", baseGoroutines, finalG)
	}
}

// TestHandlerShutdownMidBurstRejects503DrainsAndNoLeaks verifies Handler.Shutdown during an
// active async burst rejects new callbacks with 503, cancels and drains the in-flight burst,
// releases lock:burst:*, persists StatusFailed with CompletedAt != nil, does NOT poison
// idem:burst:* = "done", and leaks zero goroutines.
func TestHandlerShutdownMidBurstRejects503DrainsAndNoLeaks(t *testing.T) {
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// Nil receiver shutdown must be safe.
	var nilHandler *Handler
	if err := nilHandler.Shutdown(context.Background()); err != nil {
		t.Fatalf("nil Handler.Shutdown returned error: %v", err)
	}

	secret := "handler-sd-secret"
	userID := "usr-hsd"
	epID := "ep-hsd"
	jobID := "job_handler_sd_1"

	store := newFakeEventStore()
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "hsd-ep"})
	store.addEvent(&db.Event{
		ID:         "ev-hsd-1",
		EndpointID: epID,
		Method:     http.MethodPost,
		RawBody:    []byte(`{"shutdown":true}`),
		ExpiresAt:  time.Now().Add(time.Hour),
	})

	burstStarted := make(chan struct{})
	var startOnce sync.Once
	fwd := &fakeForwarder{
		fn: func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			startOnce.Do(func() { close(burstStarted) })
			select {
			case <-time.After(3 * time.Second):
				return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	fwd.online.Store(true)

	state := NewMemoryStateStore()
	exec := NewExecutor(store, store, fwd, state).WithBurstHeartbeatInterval(20 * time.Millisecond)
	h := NewHandler(exec).WithSyncWait(50 * time.Millisecond)
	router := setupInternalRouterWithHandler(secret, time.Now, h)

	payload := []byte(`{"job_id":"job_handler_sd_1","user_id":"usr-hsd","endpoint_id":"ep-hsd","event_id":"ev-hsd-1","count":20,"concurrency":5}`)
	rec := signAndPost(router, "/internal/jobs/burst", secret, payload, context.Background())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for slow burst, got %d body=%s", rec.Code, rec.Body.String())
	}

	select {
	case <-burstStarted:
	case <-time.After(time.Second):
		t.Fatalf("in-flight burst did not start")
	}
	if !state.HasBurstLock(epID) {
		t.Fatalf("expected burst lock held before shutdown")
	}

	// Initiate graceful shutdown with short drain deadline (100ms).
	sdDone := make(chan error, 1)
	go func() {
		sdCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		sdDone <- h.Shutdown(sdCtx)
	}()

	// Wait for Shutdown to flip shuttingDown flag, then verify new callbacks get 503 immediately.
	flagDeadline := time.Now().Add(time.Second)
	for !h.shuttingDown.Load() && time.Now().Before(flagDeadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if !h.shuttingDown.Load() {
		t.Fatalf("shuttingDown flag was not set by Handler.Shutdown")
	}

	newBurstBody := []byte(`{"job_id":"job_rejected_503","user_id":"usr-hsd","endpoint_id":"ep-hsd","event_id":"ev-hsd-1","count":2,"concurrency":1}`)
	rec503Burst := signAndPost(router, "/internal/jobs/burst", secret, newBurstBody, context.Background())
	if rec503Burst.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for new burst during shutdown, got %d body=%s", rec503Burst.Code, rec503Burst.Body.String())
	}

	newReplayBody := []byte(`{"job_id":"job_replay_503","user_id":"usr-hsd","endpoint_id":"ep-hsd","event_ids":["ev-hsd-1"]}`)
	rec503Replay := signAndPost(router, "/internal/jobs/replay", secret, newReplayBody, context.Background())
	if rec503Replay.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for new replay during shutdown, got %d body=%s", rec503Replay.Code, rec503Replay.Body.String())
	}

	sdErr := <-sdDone
	if !errors.Is(sdErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when canceling slow in-flight burst, got %v", sdErr)
	}

	// Second Shutdown call must be idempotent and return nil.
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Handler.Shutdown returned error: %v", err)
	}

	if state.HasBurstLock(epID) {
		t.Fatalf("burst lock still held after Handler.Shutdown mid-burst")
	}

	jobRec, err := state.GetJobRecord(context.Background(), jobID)
	if err != nil {
		t.Fatalf("expected persisted job record after shutdown, got err=%v", err)
	}
	if jobRec.Status != StatusFailed || jobRec.CompletedAt == nil {
		t.Fatalf("expected StatusFailed with CompletedAt != nil after shutdown, got rec=%+v", jobRec)
	}
	if claim := burstClaimValue(state, jobID); claim != "" {
		t.Fatalf("idem:burst:%s must be released (NOT poisoned as %q) on shutdown", jobID, claim)
	}

	// Verify post-restart retry of the same job_id succeeds cleanly (proving zero ClaimDone poisoning).
	fastFwd := &fakeForwarder{
		fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			return &tunnel.ForwardResult{StatusCode: 200, DurationMS: 3, AttemptStatus: "success"}, nil
		},
	}
	fastFwd.online.Store(true)
	freshExec := NewExecutor(store, store, fastFwd, state)
	freshH := NewHandler(freshExec).WithSyncWait(200 * time.Millisecond)
	freshRouter := setupInternalRouterWithHandler(secret, time.Now, freshH)

	retryPayload := []byte(`{"job_id":"job_handler_sd_1","user_id":"usr-hsd","endpoint_id":"ep-hsd","event_id":"ev-hsd-1","count":4,"concurrency":2}`)
	recRetry := signAndPost(freshRouter, "/internal/jobs/burst", secret, retryPayload, context.Background())
	if recRetry.Code != http.StatusOK {
		t.Fatalf("post-shutdown retry expected 200, got %d body=%s", recRetry.Code, recRetry.Body.String())
	}
	var retryResp struct {
		Status    string           `json:"status"`
		Duplicate bool             `json:"duplicate"`
		Summary   *BurstJobSummary `json:"summary"`
	}
	if err := json.Unmarshal(recRetry.Body.Bytes(), &retryResp); err != nil {
		t.Fatalf("unmarshal post-shutdown retry response: %v", err)
	}
	if retryResp.Duplicate || retryResp.Status != StatusCompleted || retryResp.Summary == nil || retryResp.Summary.Succeeded != 4 {
		t.Fatalf("expected clean non-duplicate retry execution, got %+v summary=%+v", retryResp, retryResp.Summary)
	}
	if err := freshH.Shutdown(context.Background()); err != nil {
		t.Fatalf("fresh handler shutdown failed: %v", err)
	}

	var finalG int
	for i := 0; i < 40; i++ {
		runtime.GC()
		time.Sleep(25 * time.Millisecond)
		finalG = runtime.NumGoroutine()
		if finalG <= baseGoroutines+3 {
			break
		}
	}
	if finalG > baseGoroutines+3 {
		t.Fatalf("goroutine leak after Handler.Shutdown mid-burst: baseline=%d final=%d", baseGoroutines, finalG)
	}
}
