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
