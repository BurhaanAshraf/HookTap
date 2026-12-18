package jobs

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
)

// Handler serves HMAC-authenticated /internal/jobs/{replay,burst,retention} callbacks.
type Handler struct {
	executor *Executor
}

// NewHandler creates an internal jobs webhook Handler.
func NewHandler(executor *Executor) *Handler {
	return &Handler{executor: executor}
}

// Replay handles POST /internal/jobs/replay.
// Always unmarshals from the verified raw body stored in Gin context by VerifyWebhookMiddleware.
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

	summary, err := h.executor.ExecuteReplay(c.Request.Context(), payload)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status":  StatusCompleted,
		"summary": summary,
	})
}

// Burst handles POST /internal/jobs/burst.
// Duplicate callbacks arriving while in flight return 200 { status: "running", duplicate: true };
// duplicate callbacks after completion return 200 { status: "completed", duplicate: true, summary }.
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

	res, err := h.executor.ExecuteBurst(c.Request.Context(), payload)
	if err != nil {
		if errors.Is(err, ErrBurstAlreadyRunning) || (res != nil && res.LockConflict) {
			c.JSON(http.StatusConflict, gin.H{
				"error":   "BURST_ALREADY_RUNNING",
				"message": "another burst test is already running for this endpoint",
			})
			return
		}
		if errors.Is(err, db.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	resp := gin.H{
		"job_id": res.JobID,
		"status": res.Status,
	}
	if res.Duplicate {
		resp["duplicate"] = true
	}
	if res.Summary != nil {
		resp["summary"] = res.Summary
	}
	c.JSON(http.StatusOK, resp)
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
