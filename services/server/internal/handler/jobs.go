package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
	"github.com/hooktap/hooktap/services/server/internal/jobs"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
)

const (
	MaxScheduleDelaySec = 86400
	JobsRateLimitPerMin = 30
)

// JobsRepo defines the DB lookups needed by JobsHandler.
type JobsRepo interface {
	GetEventByID(ctx context.Context, id string) (*db.Event, *db.Endpoint, error)
	GetEndpointByID(ctx context.Context, id string) (*db.Endpoint, error)
	GetEventsByIDsForEndpoint(ctx context.Context, endpointID string, eventIDs []string) ([]string, error)
}

// JobsTunnelChecker queries whether an endpoint currently has a live CLI tunnel.
type JobsTunnelChecker interface {
	IsOnline(ctx context.Context, endpointID string) bool
}

// JobsHandler serves authenticated Chunk 6 scheduling, bulk replay, burst test, and job status endpoints.
type JobsHandler struct {
	repo       JobsRepo
	tunnel     JobsTunnelChecker
	dispatcher dispatcher.JobDispatcher
	state      jobs.StateStore
	limiter    ratelimit.RateLimiter
	now        func() time.Time
}

// NewJobsHandler creates a JobsHandler.
func NewJobsHandler(
	repo JobsRepo,
	tunnelChecker JobsTunnelChecker,
	disp dispatcher.JobDispatcher,
	state jobs.StateStore,
	limiter ratelimit.RateLimiter,
) *JobsHandler {
	return &JobsHandler{
		repo:       repo,
		tunnel:     tunnelChecker,
		dispatcher: disp,
		state:      state,
		limiter:    limiter,
		now:        time.Now,
	}
}

// WithClock overrides the clock used by JobsHandler (for deterministic tests).
func (h *JobsHandler) WithClock(fn func() time.Time) *JobsHandler {
	if fn != nil {
		h.now = fn
	}
	return h
}

// ScheduleReplay handles POST /api/v1/events/:id/schedule-replay ({ delay_sec }).
// Allowed even if the tunnel is currently offline (tunnel state is checked when the job fires).
func (h *JobsHandler) ScheduleReplay(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	ctx := c.Request.Context()
	ev, ep, err := h.repo.GetEventByID(ctx, c.Param("id"))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
			return
		}
		if errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid event id"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load event"})
		return
	}
	if ep.IsSandbox {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scheduled replay is not supported for sandbox endpoints"})
		return
	}
	if ep.UserID == nil || *ep.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
		return
	}

	if !h.enforceJobRateLimit(c, ep.ID) {
		return
	}

	var req struct {
		DelaySec int `json:"delay_sec"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	if req.DelaySec < 1 || req.DelaySec > MaxScheduleDelaySec {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("delay_sec must be between 1 and %d", MaxScheduleDelaySec),
		})
		return
	}

	jobID := newJobID()
	runAt := h.now().UTC().Add(time.Duration(req.DelaySec) * time.Second)
	payloadRaw, err := json.Marshal(jobs.ReplayJobPayload{
		JobID:       jobID,
		UserID:      user.ID,
		EndpointID:  ep.ID,
		EventID:     ev.ID,
		EventIDs:    []string{ev.ID},
		TriggerType: jobs.TriggerScheduledReplay,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encode scheduled replay job"})
		return
	}

	// Ensure job:result:{job_id} outlives the scheduled delay by at least 1 hour.
	initialTTL := max(jobs.DefaultJobResultTTL, time.Duration(req.DelaySec)*time.Second+jobs.DefaultJobResultTTL)
	if h.state != nil {
		_ = h.state.SaveJobRecord(ctx, &jobs.JobRecord{
			JobID:       jobID,
			UserID:      user.ID,
			EndpointID:  ep.ID,
			EventID:     ev.ID,
			Type:        string(dispatcher.JobTypeReplay),
			Mode:        h.dispatcher.Mode(),
			Status:      jobs.StatusScheduled,
			ScheduledAt: runAt,
		}, initialTTL)
	}

	res, err := h.dispatcher.Dispatch(ctx, dispatcher.JobRequest{
		JobID:          jobID,
		Type:           dispatcher.JobTypeReplay,
		IdempotencyKey: fmt.Sprintf("replay:%s:%s", jobID, ev.ID),
		RunAt:          runAt,
		Payload:        payloadRaw,
	})
	if err != nil {
		h.markDispatchFailure(ctx, jobID, user.ID, ep.ID, ev.ID, string(dispatcher.JobTypeReplay), err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to schedule replay job"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"job_id":          res.JobID,
		"status":          jobs.StatusScheduled,
		"mode":            res.Mode,
		"event_id":        ev.ID,
		"endpoint_id":     ep.ID,
		"delay_sec":       req.DelaySec,
		"scheduled_at":    res.ScheduledAt,
		"external_job_id": res.ExternalJobID,
	})
}

// BulkReplay handles POST /api/v1/endpoints/:id/bulk-replay ({ event_ids }).
func (h *JobsHandler) BulkReplay(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	ctx := c.Request.Context()
	ep, err := h.repo.GetEndpointByID(ctx, c.Param("id"))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) || errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load endpoint"})
		return
	}
	if ep.IsSandbox {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bulk replay is not supported for sandbox endpoints"})
		return
	}
	if ep.UserID == nil || *ep.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
		return
	}

	if !h.enforceJobRateLimit(c, ep.ID) {
		return
	}

	var req struct {
		EventIDs []string `json:"event_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}

	ids := dedupeTrimIDs(req.EventIDs)
	if len(ids) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "event_ids must contain at least 1 event id"})
		return
	}
	if len(ids) > jobs.MaxBulkReplayEvents {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("bulk replay cannot exceed %d events", jobs.MaxBulkReplayEvents),
		})
		return
	}

	found, err := h.repo.GetEventsByIDsForEndpoint(ctx, ep.ID, ids)
	if err != nil {
		if errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "event_ids contains an invalid event id"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to verify event ownership"})
		return
	}
	if len(found) != len(ids) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "one or more event_ids do not belong to this endpoint"})
		return
	}

	if h.tunnel == nil || !h.tunnel.IsOnline(ctx, ep.ID) {
		c.JSON(http.StatusConflict, gin.H{
			"error":   "TUNNEL_OFFLINE",
			"message": "no active CLI tunnel connected for this endpoint",
		})
		return
	}

	jobID := newJobID()
	now := h.now().UTC()
	payloadRaw, err := json.Marshal(jobs.ReplayJobPayload{
		JobID:       jobID,
		UserID:      user.ID,
		EndpointID:  ep.ID,
		EventIDs:    ids,
		TriggerType: jobs.TriggerScheduledReplay,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encode bulk replay job"})
		return
	}

	if h.state != nil {
		_ = h.state.SaveJobRecord(ctx, &jobs.JobRecord{
			JobID:       jobID,
			UserID:      user.ID,
			EndpointID:  ep.ID,
			Type:        string(dispatcher.JobTypeReplay),
			Mode:        h.dispatcher.Mode(),
			Status:      jobs.StatusQueued,
			ScheduledAt: now,
		}, jobs.DefaultJobResultTTL)
	}

	res, err := h.dispatcher.Dispatch(ctx, dispatcher.JobRequest{
		JobID:          jobID,
		Type:           dispatcher.JobTypeReplay,
		IdempotencyKey: fmt.Sprintf("bulk:%s:%s", jobID, ep.ID),
		RunAt:          now,
		Payload:        payloadRaw,
	})
	if err != nil {
		h.markDispatchFailure(ctx, jobID, user.ID, ep.ID, "", string(dispatcher.JobTypeReplay), err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to queue bulk replay job"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"job_id":          res.JobID,
		"status":          jobs.StatusQueued,
		"mode":            res.Mode,
		"endpoint_id":     ep.ID,
		"count":           len(ids),
		"scheduled_at":    res.ScheduledAt,
		"external_job_id": res.ExternalJobID,
	})
}

// Burst handles POST /api/v1/events/:id/burst ({ count, concurrency }).
func (h *JobsHandler) Burst(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	ctx := c.Request.Context()
	ev, ep, err := h.repo.GetEventByID(ctx, c.Param("id"))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
			return
		}
		if errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid event id"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load event"})
		return
	}
	if ep.IsSandbox {
		c.JSON(http.StatusBadRequest, gin.H{"error": "burst testing is not supported for sandbox endpoints"})
		return
	}
	if ep.UserID == nil || *ep.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
		return
	}

	if !h.enforceJobRateLimit(c, ep.ID) {
		return
	}

	var req struct {
		Count       int `json:"count"`
		Concurrency int `json:"concurrency"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
		return
	}
	if req.Count < 1 || req.Count > jobs.MaxBurstCount {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("count must be between 1 and %d", jobs.MaxBurstCount),
		})
		return
	}
	if req.Concurrency < 1 || req.Concurrency > jobs.MaxBurstConcurrency {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("concurrency must be between 1 and %d", jobs.MaxBurstConcurrency),
		})
		return
	}

	if h.tunnel == nil || !h.tunnel.IsOnline(ctx, ep.ID) {
		c.JSON(http.StatusConflict, gin.H{
			"error":   "TUNNEL_OFFLINE",
			"message": "no active CLI tunnel connected for this endpoint",
		})
		return
	}

	jobID := newJobID()
	if h.state != nil {
		acquired, lockErr := h.state.AcquireBurstLock(ctx, ep.ID, jobID, jobs.BurstLockTTL)
		if lockErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check burst lock"})
			return
		}
		if !acquired {
			c.JSON(http.StatusConflict, gin.H{
				"error":   "BURST_ALREADY_RUNNING",
				"message": "another burst test is already running for this endpoint",
			})
			return
		}
	}

	now := h.now().UTC()
	payloadRaw, err := json.Marshal(jobs.BurstJobPayload{
		JobID:       jobID,
		UserID:      user.ID,
		EndpointID:  ep.ID,
		EventID:     ev.ID,
		Count:       req.Count,
		Concurrency: req.Concurrency,
	})
	if err != nil {
		h.releaseBurstLockSafe(ctx, ep.ID, jobID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encode burst job"})
		return
	}

	if h.state != nil {
		_ = h.state.SaveJobRecord(ctx, &jobs.JobRecord{
			JobID:       jobID,
			UserID:      user.ID,
			EndpointID:  ep.ID,
			EventID:     ev.ID,
			Type:        string(dispatcher.JobTypeBurst),
			Mode:        h.dispatcher.Mode(),
			Status:      jobs.StatusQueued,
			ScheduledAt: now,
		}, jobs.DefaultJobResultTTL)
	}

	res, err := h.dispatcher.Dispatch(ctx, dispatcher.JobRequest{
		JobID:          jobID,
		Type:           dispatcher.JobTypeBurst,
		IdempotencyKey: fmt.Sprintf("burst:%s", jobID),
		RunAt:          now,
		Payload:        payloadRaw,
	})
	if err != nil {
		// Release pre-acquired burst lock immediately if dispatch fails.
		h.releaseBurstLockSafe(ctx, ep.ID, jobID)
		h.markDispatchFailure(ctx, jobID, user.ID, ep.ID, ev.ID, string(dispatcher.JobTypeBurst), err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to queue burst job"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"job_id":          res.JobID,
		"status":          jobs.StatusQueued,
		"mode":            res.Mode,
		"event_id":        ev.ID,
		"endpoint_id":     ep.ID,
		"count":           req.Count,
		"concurrency":     req.Concurrency,
		"scheduled_at":    res.ScheduledAt,
		"external_job_id": res.ExternalJobID,
	})
}

// GetJob handles owner-scoped GET /api/v1/jobs/:job_id.
func (h *JobsHandler) GetJob(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	if h.state == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "job not found"})
		return
	}

	rec, err := h.state.GetJobRecord(c.Request.Context(), c.Param("job_id"))
	if err != nil || rec == nil || rec.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "job not found"})
		return
	}

	var summary any
	if len(rec.Summary) > 0 {
		var raw json.RawMessage = rec.Summary
		summary = raw
	}

	c.JSON(http.StatusOK, gin.H{
		"job_id":       rec.JobID,
		"type":         rec.Type,
		"mode":         rec.Mode,
		"endpoint_id":  rec.EndpointID,
		"event_id":     rec.EventID,
		"status":       rec.Status,
		"scheduled_at": rec.ScheduledAt,
		"started_at":   rec.StartedAt,
		"completed_at": rec.CompletedAt,
		"summary":      summary,
		"error":        rec.Error,
	})
}

func (h *JobsHandler) enforceJobRateLimit(c *gin.Context, endpointID string) bool {
	key := fmt.Sprintf("rl:jobs:%s", endpointID)
	allowed, retryAfter, err := ratelimit.AllowOrDeny(c.Request.Context(), h.limiter, key, JobsRateLimitPerMin, time.Minute, true)
	if !allowed {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error":       "rate limit service unavailable",
				"retry_after": retryAfter,
			})
			return false
		}
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":       "job submission rate limit exceeded (30 req/min per endpoint)",
			"retry_after": retryAfter,
		})
		return false
	}
	return true
}

func (h *JobsHandler) releaseBurstLockSafe(ctx context.Context, endpointID, jobID string) {
	if h.state == nil {
		return
	}
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = h.state.ReleaseBurstLock(relCtx, endpointID, jobID)
}

func (h *JobsHandler) markDispatchFailure(ctx context.Context, jobID, userID, endpointID, eventID, jobType string, err error) {
	log.Printf("job dispatch failed (job_id=%s type=%s endpoint_id=%s): %v", jobID, jobType, endpointID, err)
	if h.state == nil {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	now := h.now().UTC()
	_ = h.state.SaveJobRecord(saveCtx, &jobs.JobRecord{
		JobID:       jobID,
		UserID:      userID,
		EndpointID:  endpointID,
		EventID:     eventID,
		Type:        jobType,
		Mode:        h.dispatcher.Mode(),
		Status:      jobs.StatusFailed,
		ScheduledAt: now,
		CompletedAt: &now,
		Error:       "failed to dispatch job to scheduler",
	}, jobs.DefaultJobResultTTL)
}

func dedupeTrimIDs(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "" {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func newJobID() string {
	h, err := crypto.RandomTokenHex(16)
	if err != nil {
		return fmt.Sprintf("job_%d", time.Now().UnixNano())
	}
	return "job_" + h
}
