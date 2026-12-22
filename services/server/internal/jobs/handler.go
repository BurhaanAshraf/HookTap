package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
)

const (
	DefaultHandlerSyncWait   = 5 * time.Second
	DefaultHandlerJobTimeout = 10 * time.Minute
)

// Handler serves HMAC-authenticated /internal/jobs/{replay,burst,retention} callbacks.
type Handler struct {
	executor *Executor

	bgCtx    context.Context
	bgCancel context.CancelFunc

	mu           sync.Mutex
	wg           sync.WaitGroup
	shuttingDown atomic.Bool

	syncWait   time.Duration
	jobTimeout time.Duration
}

// NewHandler creates an internal jobs webhook Handler.
func NewHandler(executor *Executor) *Handler {
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &Handler{
		executor:   executor,
		bgCtx:      bgCtx,
		bgCancel:   bgCancel,
		syncWait:   DefaultHandlerSyncWait,
		jobTimeout: DefaultHandlerJobTimeout,
	}
}

// WithSyncWait overrides how long Replay/Burst wait synchronously before returning 202 Accepted.
func (h *Handler) WithSyncWait(d time.Duration) *Handler {
	if h != nil && d > 0 {
		h.syncWait = d
	}
	return h
}

// WithJobTimeout overrides the per-job execution timeout bound to the handler's background context.
func (h *Handler) WithJobTimeout(d time.Duration) *Handler {
	if h != nil && d > 0 {
		h.jobTimeout = d
	}
	return h
}

// Shutdown rejects new detached jobs immediately (503 Service Unavailable), drains in-flight
// detached jobs up to ctx, and cancels remaining background work if ctx expires — leaving zero
// leaked goroutines. Safe to call on a nil receiver or multiple times.
func (h *Handler) Shutdown(ctx context.Context) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if h.shuttingDown.Swap(true) {
		h.mu.Unlock()
		return nil
	}
	h.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		if h.bgCancel != nil {
			h.bgCancel()
		}
		return nil
	case <-ctx.Done():
		if h.bgCancel != nil {
			h.bgCancel()
		}
		<-done
		return ctx.Err()
	}
}

func (h *Handler) tryAcquireJob() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shuttingDown.Load() {
		return false
	}
	h.wg.Add(1)
	return true
}

func (h *Handler) bgContext() context.Context {
	if h.bgCtx != nil {
		return h.bgCtx
	}
	return context.Background()
}

func (h *Handler) effectiveSyncWait() time.Duration {
	if h.syncWait > 0 {
		return h.syncWait
	}
	return DefaultHandlerSyncWait
}

func (h *Handler) effectiveJobTimeout() time.Duration {
	if h.jobTimeout > 0 {
		return h.jobTimeout
	}
	return DefaultHandlerJobTimeout
}

type replayOutcome struct {
	summary *ReplayJobSummary
	err     error
}

type burstOutcome struct {
	res *BurstExecutionResult
	err error
}

// Replay handles POST /internal/jobs/replay.
// Always unmarshals from the verified raw body stored in Gin context by VerifyWebhookMiddleware.
// Fast executions (<= syncWait) return 200 OK synchronously; longer replays return 202 Accepted
// while server-scoped background execution completes undisturbed.
func (h *Handler) Replay(c *gin.Context) {
	rawBody, ok := RawBodyFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unverified webhook payload"})
		return
	}

	var payload ReplayJobPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid replay job payload"})
		return
	}

	ids := normalizeEventIDs(payload.EventID, payload.EventIDs)
	if len(ids) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "event_id or event_ids is required"})
		return
	}
	if len(ids) > MaxBulkReplayEvents {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bulk replay cannot exceed 50 events"})
		return
	}

	payload.JobID = strings.TrimSpace(payload.JobID)
	if payload.JobID == "" {
		payload.JobID = generateJobID()
	}
	jobID := payload.JobID

	if !h.tryAcquireJob() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "server is shutting down"})
		return
	}

	resultCh := make(chan replayOutcome, 1)
	go func(p ReplayJobPayload) {
		defer h.wg.Done()
		jobCtx, cancel := context.WithTimeout(h.bgContext(), h.effectiveJobTimeout())
		defer cancel()
		summary, err := h.executor.ExecuteReplay(jobCtx, p)
		resultCh <- replayOutcome{summary: summary, err: err}
	}(payload)

	timer := time.NewTimer(h.effectiveSyncWait())
	defer timer.Stop()

	select {
	case out := <-resultCh:
		if out.err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": out.err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"status":  StatusCompleted,
			"summary": out.summary,
		})
	case <-timer.C:
		c.JSON(http.StatusAccepted, gin.H{
			"job_id": jobID,
			"status": StatusRunning,
		})
	case <-c.Request.Context().Done():
		return
	}
}

// Burst handles POST /internal/jobs/burst.
// Duplicate callbacks arriving while in flight return 200 { status: "running", duplicate: true };
// duplicate callbacks after completion return 200 { status: "completed", duplicate: true, summary }.
// Fast bursts (<= syncWait) return exact synchronous status (200/404/409/500); longer bursts
// return 202 Accepted while server-scoped background execution completes undisturbed.
func (h *Handler) Burst(c *gin.Context) {
	rawBody, ok := RawBodyFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unverified webhook payload"})
		return
	}

	var payload BurstJobPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid burst job payload"})
		return
	}
	if strings.TrimSpace(payload.EventID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "event_id is required"})
		return
	}
	if payload.Count < 1 || payload.Count > MaxBurstCount {
		c.JSON(http.StatusBadRequest, gin.H{"error": "count must be between 1 and 100"})
		return
	}
	if payload.Concurrency < 1 || payload.Concurrency > MaxBurstConcurrency {
		c.JSON(http.StatusBadRequest, gin.H{"error": "concurrency must be between 1 and 20"})
		return
	}

	payload.JobID = strings.TrimSpace(payload.JobID)
	if payload.JobID == "" {
		payload.JobID = generateJobID()
	}
	jobID := payload.JobID

	if !h.tryAcquireJob() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "server is shutting down"})
		return
	}

	resultCh := make(chan burstOutcome, 1)
	go func(p BurstJobPayload) {
		defer h.wg.Done()
		jobCtx, cancel := context.WithTimeout(h.bgContext(), h.effectiveJobTimeout())
		defer cancel()
		res, err := h.executor.ExecuteBurst(jobCtx, p)
		resultCh <- burstOutcome{res: res, err: err}
	}(payload)

	timer := time.NewTimer(h.effectiveSyncWait())
	defer timer.Stop()

	select {
	case out := <-resultCh:
		if out.err != nil {
			if errors.Is(out.err, ErrBurstAlreadyRunning) || (out.res != nil && out.res.LockConflict) {
				c.JSON(http.StatusConflict, gin.H{
					"error":   "BURST_ALREADY_RUNNING",
					"message": "another burst test is already running for this endpoint",
				})
				return
			}
			if errors.Is(out.err, db.ErrNotFound) {
				c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": out.err.Error()})
			return
		}

		resp := gin.H{
			"job_id": out.res.JobID,
			"status": out.res.Status,
		}
		if out.res.Duplicate {
			resp["duplicate"] = true
		}
		if out.res.Summary != nil {
			resp["summary"] = out.res.Summary
		}
		c.JSON(http.StatusOK, resp)
	case <-timer.C:
		c.JSON(http.StatusAccepted, gin.H{
			"job_id": jobID,
			"status": StatusRunning,
		})
	case <-c.Request.Context().Done():
		return
	}
}

// Retention handles POST /internal/jobs/retention.
func (h *Handler) Retention(c *gin.Context) {
	if _, ok := RawBodyFromContext(c); !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unverified webhook payload"})
		return
	}

	summary, err := h.executor.ExecuteRetention(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "retention sweep failed"})
		return
	}
	c.JSON(http.StatusOK, summary)
}
