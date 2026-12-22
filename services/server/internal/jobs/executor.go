package jobs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

const (
	MaxBulkReplayEvents   = 50
	BulkReplayConcurrency = 5
	MaxBurstCount         = 100
	MaxBurstConcurrency   = 20

	TriggerScheduledReplay = "scheduled_replay"
	TriggerBurstTest       = "burst_test"
)

// EventStore defines the event and attempt persistence methods needed by Executor.
type EventStore interface {
	GetEventByID(ctx context.Context, id string) (*db.Event, *db.Endpoint, error)
	InsertDeliveryAttempt(ctx context.Context, a *db.DeliveryAttempt) error
}

// RetentionStore defines expired-row cleanup methods needed by Executor.
type RetentionStore interface {
	DeleteExpiredEvents(ctx context.Context) (int64, error)
	DeleteExpiredSandboxEndpoints(ctx context.Context) (int64, error)
}

// TunnelForwarder forwards replayed and burst requests over active CLI WebSocket tunnels.
type TunnelForwarder interface {
	IsOnline(ctx context.Context, endpointID string) bool
	Forward(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

// ReplayJobPayload is the JSON payload for /internal/jobs/replay and local replay jobs.
type ReplayJobPayload struct {
	JobID       string   `json:"job_id"`
	UserID      string   `json:"user_id,omitempty"`
	EndpointID  string   `json:"endpoint_id,omitempty"`
	EventID     string   `json:"event_id,omitempty"`
	EventIDs    []string `json:"event_ids,omitempty"`
	TriggerType string   `json:"trigger_type,omitempty"`
}

// ReplayJobSummary summarizes the outcomes of a scheduled or bulk replay job.
type ReplayJobSummary struct {
	JobID            string `json:"job_id"`
	TriggerType      string `json:"trigger_type"`
	Requested        int    `json:"requested"`
	Dispatched       int    `json:"dispatched"`
	Succeeded        int    `json:"succeeded"`
	HTTPError        int    `json:"http_error"`
	Timeout          int    `json:"timeout"`
	TunnelOffline    int    `json:"tunnel_offline"`
	NetworkError     int    `json:"network_error"`
	SkippedDuplicate int    `json:"skipped_duplicate"`
	SkippedNotFound  int    `json:"skipped_not_found"`
	SkippedOffline   int    `json:"skipped_offline"`
	TotalDurationMS  int    `json:"total_duration_ms"`
}

// BurstJobPayload is the JSON payload for /internal/jobs/burst and local burst jobs.
type BurstJobPayload struct {
	JobID       string `json:"job_id"`
	UserID      string `json:"user_id,omitempty"`
	EndpointID  string `json:"endpoint_id,omitempty"`
	EventID     string `json:"event_id"`
	Count       int    `json:"count"`
	Concurrency int    `json:"concurrency"`
}

// BurstJobSummary contains aggregate status counts and latency percentiles for a burst test.
type BurstJobSummary struct {
	JobID           string         `json:"job_id"`
	EventID         string         `json:"event_id"`
	EndpointID      string         `json:"endpoint_id"`
	Requested       int            `json:"requested"`
	Concurrency     int            `json:"concurrency"`
	Dispatched      int            `json:"dispatched"`
	Succeeded       int            `json:"succeeded"`
	HTTPError       int            `json:"http_error"`
	Timeout         int            `json:"timeout"`
	TunnelOffline   int            `json:"tunnel_offline"`
	NetworkError    int            `json:"network_error"`
	SkippedOffline  int            `json:"skipped_offline"`
	StatusCounts    map[string]int `json:"status_counts"`
	MinLatencyMS    int            `json:"min_latency_ms"`
	AvgLatencyMS    int            `json:"avg_latency_ms"`
	P95LatencyMS    int            `json:"p95_latency_ms"`
	MaxLatencyMS    int            `json:"max_latency_ms"`
	TotalDurationMS int            `json:"total_duration_ms"`
}

// BurstExecutionResult wraps ExecuteBurst outcome including idempotent duplicate / lock conflict states.
type BurstExecutionResult struct {
	JobID        string           `json:"job_id"`
	Status       string           `json:"status"`
	Duplicate    bool             `json:"duplicate,omitempty"`
	LockConflict bool             `json:"-"`
	Summary      *BurstJobSummary `json:"summary,omitempty"`
}

// RetentionSummary reports rows removed by a retention sweep.
type RetentionSummary struct {
	DeletedEvents           int64     `json:"deleted_events"`
	DeletedSandboxEndpoints int64     `json:"deleted_sandbox_endpoints"`
	SweptAt                 time.Time `json:"swept_at"`
}

// Executor executes scheduled/bulk replays, burst tests, and retention sweeps identically
// whether triggered by /internal/jobs/* webhooks or the local Redis Worker.
type Executor struct {
	events                 EventStore
	retention              RetentionStore
	forwarder              TunnelForwarder
	state                  StateStore
	now                    func() time.Time
	burstHeartbeatInterval time.Duration
}

// NewExecutor creates a job Executor.
func NewExecutor(events EventStore, retention RetentionStore, forwarder TunnelForwarder, state StateStore) *Executor {
	return &Executor{
		events:                 events,
		retention:              retention,
		forwarder:              forwarder,
		state:                  state,
		now:                    time.Now,
		burstHeartbeatInterval: BurstLockTTL / 3,
	}
}

// WithClock overrides the clock used by Executor (for deterministic tests).
func (e *Executor) WithClock(fn func() time.Time) *Executor {
	if fn != nil {
		e.now = fn
	}
	return e
}

// WithBurstHeartbeatInterval overrides how frequently ExecuteBurst refreshes lock:burst:{epID}.
func (e *Executor) WithBurstHeartbeatInterval(d time.Duration) *Executor {
	if d > 0 {
		e.burstHeartbeatInterval = d
	}
	return e
}

// ExecuteReplay runs a single scheduled replay or bulk replay (up to 50 events, concurrency 5).
// Per SPEC, it records delivery_attempts with trigger_type='scheduled_replay' without mutating
// events.delivery_state and skips duplicate event deliveries idempotently via idem:replay:{job_id}:{event_id}.
func (e *Executor) ExecuteReplay(ctx context.Context, payload ReplayJobPayload) (*ReplayJobSummary, error) {
	start := e.now().UTC()

	ids := normalizeEventIDs(payload.EventID, payload.EventIDs)
	if len(ids) == 0 {
		return nil, errors.New("jobs: at least one event_id is required")
	}
	if len(ids) > MaxBulkReplayEvents {
		return nil, fmt.Errorf("jobs: bulk replay exceeds maximum of %d events", MaxBulkReplayEvents)
	}

	jobID := strings.TrimSpace(payload.JobID)
	if jobID == "" {
		jobID = generateJobID()
	}

	triggerType := TriggerScheduledReplay

	prevStatus := e.markJobRunning(ctx, jobID, payload.UserID, payload.EndpointID, firstEventID(ids), "replay")

	summary := &ReplayJobSummary{
		JobID:       jobID,
		TriggerType: triggerType,
		Requested:   len(ids),
	}

	var (
		mu           sync.Mutex
		disconnected atomic.Bool
		canceled     atomic.Bool
		processed    atomic.Int32
		wg           sync.WaitGroup
	)

	workers := BulkReplayConcurrency
	if len(ids) < workers {
		workers = len(ids)
	}
	workCh := make(chan string, len(ids))
	for _, id := range ids {
		workCh <- id
	}
	close(workCh)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for eventID := range workCh {
				if ctx.Err() != nil {
					canceled.Store(true)
					return
				}

				if e.state != nil {
					claimed, claimErr := e.state.ClaimReplayEvent(ctx, jobID, eventID, ReplayIdemTTL)
					if claimErr != nil && ctx.Err() != nil {
						canceled.Store(true)
						return
					}
					if claimErr == nil && !claimed {
						mu.Lock()
						summary.SkippedDuplicate++
						mu.Unlock()
						processed.Add(1)
						continue
					}
				}

				if ctx.Err() != nil {
					// Context canceled after claim before execution; do not poison idem key as "done".
					canceled.Store(true)
					return
				}

				if disconnected.Load() {
					mu.Lock()
					summary.SkippedOffline++
					mu.Unlock()
					processed.Add(1)
					e.completeReplayIdem(ctx, jobID, eventID)
					continue
				}

				ev, ep, err := e.events.GetEventByID(ctx, eventID)
				if err != nil {
					if ctx.Err() != nil {
						canceled.Store(true)
						return
					}
					if errors.Is(err, db.ErrNotFound) {
						mu.Lock()
						summary.SkippedNotFound++
						mu.Unlock()
						processed.Add(1)
						e.completeReplayIdem(ctx, jobID, eventID)
						continue
					}
					mu.Lock()
					summary.NetworkError++
					mu.Unlock()
					processed.Add(1)
					e.completeReplayIdem(ctx, jobID, eventID)
					continue
				}

				if ep.IsSandbox || (payload.EndpointID != "" && ev.EndpointID != payload.EndpointID) {
					mu.Lock()
					summary.SkippedNotFound++
					mu.Unlock()
					processed.Add(1)
					e.completeReplayIdem(ctx, jobID, eventID)
					continue
				}

				reqFrame := tunnel.RequestFrame{
					Type:        tunnel.FrameTypeHTTPRequest,
					EventID:     ev.ID,
					TriggerType: triggerType,
					Method:      ev.Method,
					Subpath:     ev.Subpath,
					QueryString: ev.QueryString,
					Headers:     stripReplayHeaders(ev.Headers),
					BodyB64:     base64.StdEncoding.EncodeToString(ev.RawBody),
				}

				var res *tunnel.ForwardResult
				var fwdErr error
				if e.forwarder == nil {
					fwdErr = tunnel.ErrTunnelOffline
				} else {
					res, fwdErr = e.forwarder.Forward(ctx, ev.EndpointID, reqFrame)
				}

				fwdCanceled := fwdErr != nil && ctx.Err() != nil && !errors.Is(fwdErr, tunnel.ErrTunnelOffline)
				if fwdCanceled {
					canceled.Store(true)
				}

				mu.Lock()
				summary.Dispatched++
				if fwdErr != nil {
					switch {
					case errors.Is(fwdErr, tunnel.ErrTunnelOffline):
						disconnected.Store(true)
						summary.TunnelOffline++
						mu.Unlock()
						processed.Add(1)
						// Hub.Forward intentionally skips inserting an attempt on pre-dispatch tc==nil.
						// For async scheduled/bulk replays, record a tunnel_offline attempt so the user
						// sees the missed execution in the Attempts & Diff timeline.
						if res == nil || res.Attempt == nil {
							e.recordOfflineAttempt(ctx, ev.EndpointID, ev.ID, triggerType)
						}
						e.completeReplayIdem(ctx, jobID, eventID)
						continue
					case errors.Is(fwdErr, tunnel.ErrForwardTimeout):
						summary.Timeout++
					default:
						summary.NetworkError++
					}
				} else if res != nil && res.AttemptStatus == "success" {
					summary.Succeeded++
				} else {
					summary.HTTPError++
				}
				mu.Unlock()

				if !fwdCanceled {
					processed.Add(1)
				}
				e.completeReplayIdem(ctx, jobID, eventID)
			}
		}()
	}

	wg.Wait()
	summary.TotalDurationMS = elapsedMS(start, e.now().UTC())

	if canceled.Load() || (ctx.Err() != nil && int(processed.Load()) < len(ids)) {
		if prevStatus != StatusCompleted && !e.isJobRecordCompleted(ctx, jobID) {
			errMsg := "replay interrupted before completion"
			if ctxErr := ctx.Err(); ctxErr != nil {
				errMsg = ctxErr.Error()
			}
			e.saveFinalJobSummary(ctx, jobID, payload.UserID, payload.EndpointID, firstEventID(ids), "replay", StatusFailed, summary, errMsg)
		}
		return summary, ctx.Err()
	}

	// Do not overwrite an already-completed (or still-running original) job summary on duplicate retry.
	if summary.SkippedDuplicate == len(ids) && (prevStatus == StatusCompleted || prevStatus == StatusRunning || e.isJobRecordCompleted(ctx, jobID)) {
		return summary, nil
	}

	e.saveFinalJobSummary(ctx, jobID, payload.UserID, payload.EndpointID, firstEventID(ids), "replay", StatusCompleted, summary, "")
	return summary, nil
}

// ExecuteBurst fires up to 100 copies of a captured event with bounded concurrency (1..20),
// enforces per-endpoint single-active-burst locking and job-level idempotency, and persists
// the final aggregate summary with context.WithoutCancel(ctx) + 2s timeout.
func (e *Executor) ExecuteBurst(ctx context.Context, payload BurstJobPayload) (*BurstExecutionResult, error) {
	start := e.now().UTC()

	eventID := strings.TrimSpace(payload.EventID)
	if eventID == "" {
		return nil, errors.New("jobs: event_id is required")
	}
	if payload.Count < 1 || payload.Count > MaxBurstCount {
		return nil, fmt.Errorf("jobs: count must be between 1 and %d", MaxBurstCount)
	}
	if payload.Concurrency < 1 || payload.Concurrency > MaxBurstConcurrency {
		return nil, fmt.Errorf("jobs: concurrency must be between 1 and %d", MaxBurstConcurrency)
	}

	jobID := strings.TrimSpace(payload.JobID)
	if jobID == "" {
		jobID = generateJobID()
	}

	releasePreAcquiredLock := func(epID string) {
		if e.state == nil || epID == "" {
			return
		}
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = e.state.ReleaseBurstLock(relCtx, epID, jobID)
	}

	// Idempotency guard for duplicate scheduler webhook callbacks.
	if e.state != nil {
		claim, err := e.state.ClaimBurstJob(ctx, jobID, BurstIdemTTL)
		if err != nil && ctx.Err() != nil {
			releasePreAcquiredLock(payload.EndpointID)
			e.saveFinalJobSummary(ctx, jobID, payload.UserID, payload.EndpointID, eventID, "burst", StatusFailed, nil, err.Error())
			return nil, err
		}
		if err == nil {
			switch claim {
			case ClaimRunning:
				return &BurstExecutionResult{
					JobID:     jobID,
					Status:    StatusRunning,
					Duplicate: true,
				}, nil
			case ClaimDone:
				var cached *BurstJobSummary
				if rec, recErr := e.state.GetJobRecord(ctx, jobID); recErr == nil && len(rec.Summary) > 0 {
					var s BurstJobSummary
					if json.Unmarshal(rec.Summary, &s) == nil {
						cached = &s
					}
				}
				return &BurstExecutionResult{
					JobID:     jobID,
					Status:    StatusCompleted,
					Duplicate: true,
					Summary:   cached,
				}, nil
			}
		}
	}

	ev, ep, err := e.events.GetEventByID(ctx, eventID)
	if err != nil {
		releasePreAcquiredLock(payload.EndpointID)
		if ctx.Err() != nil {
			e.releaseBurstClaimSafe(ctx, jobID)
			e.saveFinalJobSummary(ctx, jobID, payload.UserID, payload.EndpointID, eventID, "burst", StatusFailed, nil, err.Error())
		} else {
			e.finishBurstFailure(ctx, jobID, payload.UserID, payload.EndpointID, eventID, err.Error())
		}
		return nil, err
	}
	if ep.IsSandbox {
		releasePreAcquiredLock(payload.EndpointID)
		releasePreAcquiredLock(ep.ID)
		e.finishBurstFailure(ctx, jobID, payload.UserID, ep.ID, eventID, "burst testing is not supported for sandbox endpoints")
		return nil, errors.New("jobs: burst testing is not supported for sandbox endpoints")
	}
	if payload.EndpointID != "" && ev.EndpointID != payload.EndpointID {
		releasePreAcquiredLock(payload.EndpointID)
		e.finishBurstFailure(ctx, jobID, payload.UserID, payload.EndpointID, eventID, "event does not belong to endpoint")
		return nil, db.ErrNotFound
	}

	// Acquire (or re-enter pre-acquired) per-endpoint burst lock; heartbeat every BurstLockTTL/3
	// and stop+join heartbeat goroutine BEFORE releasing the lock with WithoutCancel + 2s.
	if e.state != nil {
		acquired, lockErr := e.state.AcquireBurstLock(ctx, ep.ID, jobID, BurstLockTTL)
		if lockErr != nil {
			releasePreAcquiredLock(ep.ID)
			e.releaseBurstClaimSafe(ctx, jobID)
			e.saveFinalJobSummary(ctx, jobID, payload.UserID, ep.ID, eventID, "burst", StatusFailed, nil, "failed to acquire burst lock")
			return nil, lockErr
		}
		if !acquired {
			// Release idempotency claim so a later retry after the active burst completes can run
			// rather than falsely returning duplicate status="completed".
			e.releaseBurstClaimSafe(ctx, jobID)
			e.saveFinalJobSummary(ctx, jobID, payload.UserID, ep.ID, eventID, "burst", StatusFailed, nil, ErrBurstAlreadyRunning.Error())
			return &BurstExecutionResult{
				JobID:        jobID,
				Status:       StatusFailed,
				LockConflict: true,
			}, ErrBurstAlreadyRunning
		}

		hbCtx, stopHeartbeat := context.WithCancel(ctx)
		var hbWg sync.WaitGroup
		hbInterval := e.burstHeartbeatInterval
		if hbInterval <= 0 {
			hbInterval = BurstLockTTL / 3
		}
		hbWg.Add(1)
		go func() {
			defer hbWg.Done()
			ticker := time.NewTicker(hbInterval)
			defer ticker.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-ticker.C:
					refreshCtx, refreshCancel := context.WithTimeout(hbCtx, 2*time.Second)
					_, _ = e.state.AcquireBurstLock(refreshCtx, ep.ID, jobID, BurstLockTTL)
					refreshCancel()
				}
			}
		}()

		defer func() {
			stopHeartbeat()
			hbWg.Wait()
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			_ = e.state.ReleaseBurstLock(relCtx, ep.ID, jobID)
		}()
	}

	_ = e.markJobRunning(ctx, jobID, payload.UserID, ep.ID, ev.ID, "burst")

	concurrency := payload.Concurrency
	if concurrency > payload.Count {
		concurrency = payload.Count
	}

	summary := &BurstJobSummary{
		JobID:        jobID,
		EventID:      ev.ID,
		EndpointID:   ep.ID,
		Requested:    payload.Count,
		Concurrency:  concurrency,
		StatusCounts: make(map[string]int),
	}

	cleanHeaders := stripReplayHeaders(ev.Headers)
	bodyB64 := base64.StdEncoding.EncodeToString(ev.RawBody)

	var (
		mu           sync.Mutex
		latencies    []int
		disconnected atomic.Bool
		canceled     atomic.Bool
		wg           sync.WaitGroup
	)

	workCh := make(chan int, payload.Count)
	for i := 0; i < payload.Count; i++ {
		workCh <- i
	}
	close(workCh)

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range workCh {
				if ctx.Err() != nil {
					canceled.Store(true)
					return
				}
				if disconnected.Load() {
					mu.Lock()
					summary.SkippedOffline++
					mu.Unlock()
					continue
				}

				reqFrame := tunnel.RequestFrame{
					Type:        tunnel.FrameTypeHTTPRequest,
					EventID:     ev.ID,
					TriggerType: TriggerBurstTest,
					Method:      ev.Method,
					Subpath:     ev.Subpath,
					QueryString: ev.QueryString,
					Headers:     cloneHeaders(cleanHeaders),
					BodyB64:     bodyB64,
				}

				copyStart := e.now().UTC()
				var res *tunnel.ForwardResult
				var fwdErr error
				if e.forwarder == nil {
					fwdErr = tunnel.ErrTunnelOffline
				} else {
					res, fwdErr = e.forwarder.Forward(ctx, ep.ID, reqFrame)
				}
				durMS := elapsedMS(copyStart, e.now().UTC())
				if res != nil && res.DurationMS > 0 {
					durMS = res.DurationMS
				}

				if fwdErr != nil && ctx.Err() != nil && !errors.Is(fwdErr, tunnel.ErrTunnelOffline) {
					canceled.Store(true)
				}

				mu.Lock()
				summary.Dispatched++
				if fwdErr != nil {
					switch {
					case errors.Is(fwdErr, tunnel.ErrTunnelOffline):
						disconnected.Store(true)
						summary.TunnelOffline++
					case errors.Is(fwdErr, tunnel.ErrForwardTimeout):
						summary.Timeout++
						latencies = append(latencies, durMS)
					default:
						summary.NetworkError++
						latencies = append(latencies, durMS)
					}
				} else if res != nil {
					latencies = append(latencies, durMS)
					summary.StatusCounts[strconv.Itoa(res.StatusCode)]++
					if res.AttemptStatus == "success" {
						summary.Succeeded++
					} else {
						summary.HTTPError++
					}
				}
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	summary.TotalDurationMS = elapsedMS(start, e.now().UTC())
	populateLatencyStats(summary, latencies)

	if canceled.Load() || (ctx.Err() != nil && summary.Dispatched+summary.SkippedOffline < payload.Count) {
		errMsg := "burst interrupted before completion"
		if ctxErr := ctx.Err(); ctxErr != nil {
			errMsg = ctxErr.Error()
		}
		e.saveFinalJobSummary(ctx, jobID, payload.UserID, ep.ID, ev.ID, "burst", StatusFailed, summary, errMsg)
		e.releaseBurstClaimSafe(ctx, jobID)
		return &BurstExecutionResult{
			JobID:   jobID,
			Status:  StatusFailed,
			Summary: summary,
		}, ctx.Err()
	}

	e.saveFinalJobSummary(ctx, jobID, payload.UserID, ep.ID, ev.ID, "burst", StatusCompleted, summary, "")
	if e.state != nil {
		doneCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		_ = e.state.CompleteBurstJob(doneCtx, jobID, BurstIdemTTL)
		cancel()
	}

	return &BurstExecutionResult{
		JobID:   jobID,
		Status:  StatusCompleted,
		Summary: summary,
	}, nil
}

// ExecuteRetention sweeps expired events and expired sandbox endpoints from PostgreSQL.
func (e *Executor) ExecuteRetention(ctx context.Context) (*RetentionSummary, error) {
	if e.retention == nil {
		return nil, errors.New("jobs: retention store not configured")
	}
	deletedEvents, err := e.retention.DeleteExpiredEvents(ctx)
	if err != nil {
		return nil, err
	}
	deletedSandboxes, err := e.retention.DeleteExpiredSandboxEndpoints(ctx)
	if err != nil {
		return nil, err
	}
	return &RetentionSummary{
		DeletedEvents:           deletedEvents,
		DeletedSandboxEndpoints: deletedSandboxes,
		SweptAt:                 e.now().UTC(),
	}, nil
}

func (e *Executor) markJobRunning(ctx context.Context, jobID, userID, endpointID, eventID, jobType string) string {
	if e.state == nil || jobID == "" {
		return ""
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()

	now := e.now().UTC()
	rec, err := e.state.GetJobRecord(saveCtx, jobID)
	prevStatus := ""
	if err != nil || rec == nil {
		rec = &JobRecord{
			JobID:       jobID,
			UserID:      userID,
			EndpointID:  endpointID,
			EventID:     eventID,
			Type:        jobType,
			ScheduledAt: now,
		}
	} else {
		prevStatus = rec.Status
		if prevStatus == StatusCompleted || prevStatus == StatusRunning {
			// Never regress an already-completed or already-running record on duplicate retry.
			return prevStatus
		}
	}
	rec.Status = StatusRunning
	rec.StartedAt = &now
	rec.CompletedAt = nil
	rec.Error = ""
	// Refresh TTL to 1h on transition to running.
	_ = e.state.SaveJobRecord(saveCtx, rec, DefaultJobResultTTL)
	return prevStatus
}

func (e *Executor) isJobRecordCompleted(ctx context.Context, jobID string) bool {
	if e.state == nil || jobID == "" {
		return false
	}
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	rec, err := e.state.GetJobRecord(readCtx, jobID)
	return err == nil && rec != nil && rec.Status == StatusCompleted
}

func (e *Executor) saveFinalJobSummary(
	ctx context.Context,
	jobID, userID, endpointID, eventID, jobType, status string,
	summary any,
	errMsg string,
) {
	if e.state == nil || jobID == "" {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()

	now := e.now().UTC()
	rec, err := e.state.GetJobRecord(saveCtx, jobID)
	if err != nil || rec == nil {
		rec = &JobRecord{
			JobID:       jobID,
			UserID:      userID,
			EndpointID:  endpointID,
			EventID:     eventID,
			Type:        jobType,
			ScheduledAt: now,
		}
	}
	rec.Status = status
	rec.CompletedAt = &now
	rec.Error = errMsg
	if summary != nil {
		if raw, mErr := json.Marshal(summary); mErr == nil {
			rec.Summary = raw
		}
	}
	// Refresh TTL to 1h on completion/failure.
	_ = e.state.SaveJobRecord(saveCtx, rec, DefaultJobResultTTL)
}

func (e *Executor) finishBurstFailure(ctx context.Context, jobID, userID, endpointID, eventID, errMsg string) {
	e.saveFinalJobSummary(ctx, jobID, userID, endpointID, eventID, "burst", StatusFailed, nil, errMsg)
	if e.state != nil && jobID != "" {
		doneCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		_ = e.state.CompleteBurstJob(doneCtx, jobID, BurstIdemTTL)
		cancel()
	}
}

func (e *Executor) releaseBurstClaimSafe(ctx context.Context, jobID string) {
	if e.state == nil || jobID == "" {
		return
	}
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = e.state.ReleaseBurstClaim(relCtx, jobID)
}

func (e *Executor) completeReplayIdem(ctx context.Context, jobID, eventID string) {
	if e.state == nil {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = e.state.CompleteReplayEvent(saveCtx, jobID, eventID, ReplayIdemTTL)
}

func (e *Executor) recordOfflineAttempt(ctx context.Context, endpointID, eventID, triggerType string) {
	if e.events == nil || eventID == "" {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	msg := "no active CLI tunnel connected"
	_ = e.events.InsertDeliveryAttempt(saveCtx, &db.DeliveryAttempt{
		EventID:      eventID,
		EndpointID:   endpointID,
		TriggerType:  triggerType,
		Status:       "tunnel_offline",
		DurationMS:   0,
		ErrorMessage: &msg,
	})
}

func normalizeEventIDs(single string, many []string) []string {
	seen := make(map[string]struct{}, len(many)+1)
	out := make([]string, 0, len(many)+1)
	add := func(raw string) {
		id := strings.TrimSpace(raw)
		if id == "" {
			return
		}
		if _, exists := seen[id]; exists {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	add(single)
	for _, id := range many {
		add(id)
	}
	return out
}

func firstEventID(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

func stripReplayHeaders(src map[string][]string) map[string][]string {
	clean := tunnel.StripHopByHopHeaders(src)
	for k := range clean {
		if strings.EqualFold(k, "Content-Length") {
			delete(clean, k)
		}
	}
	return clean
}

func cloneHeaders(src map[string][]string) map[string][]string {
	if src == nil {
		return nil
	}
	cp := make(map[string][]string, len(src))
	for k, vals := range src {
		c := make([]string, len(vals))
		copy(c, vals)
		cp[k] = c
	}
	return cp
}

func populateLatencyStats(summary *BurstJobSummary, latencies []int) {
	if len(latencies) == 0 {
		return
	}
	slices.Sort(latencies)
	sum := 0
	for _, l := range latencies {
		sum += l
	}
	summary.MinLatencyMS = latencies[0]
	summary.MaxLatencyMS = latencies[len(latencies)-1]
	summary.AvgLatencyMS = sum / len(latencies)
	p95Idx := int(math.Ceil(0.95*float64(len(latencies)))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(latencies) {
		p95Idx = len(latencies) - 1
	}
	summary.P95LatencyMS = latencies[p95Idx]
}

func elapsedMS(start, end time.Time) int {
	ms := int(end.Sub(start).Milliseconds())
	if ms < 0 {
		return 0
	}
	return ms
}

func generateJobID() string {
	h, err := crypto.RandomTokenHex(16)
	if err != nil {
		return fmt.Sprintf("job_%d", time.Now().UnixNano())
	}
	return "job_" + h
}
