package handler

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
)

const (
	sandboxCreateLimitPerHour = 10
	sandboxTTL                = 24 * time.Hour
)

// SandboxStore defines persistence required for creating Quick Capture sandbox endpoints.
type SandboxStore interface {
	CreateSandboxEndpoint(ctx context.Context, slug, name string, expiresAt time.Time) (*db.Endpoint, error)
}

// SandboxHandler manages anonymous Quick Capture sandbox creation.
type SandboxHandler struct {
	repo           SandboxStore
	limiter        ratelimit.RateLimiter
	ingressBaseURL string
}

// NewSandboxHandler creates a SandboxHandler.
func NewSandboxHandler(repo SandboxStore, limiter ratelimit.RateLimiter, ingressBaseURL string) *SandboxHandler {
	return &SandboxHandler{
		repo:           repo,
		limiter:        limiter,
		ingressBaseURL: strings.TrimRight(ingressBaseURL, "/"),
	}
}

// Create handles POST /api/v1/sandbox.
func (h *SandboxHandler) Create(c *gin.Context) {
	ctx := c.Request.Context()

	rlKey := fmt.Sprintf("rl:sandbox:create:%s", c.ClientIP())
	allowed, retryAfter, rlErr := ratelimit.AllowOrDeny(ctx, h.limiter, rlKey, sandboxCreateLimitPerHour, time.Hour, true)
	if !allowed {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		if rlErr != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error":       "rate limit service unavailable",
				"retry_after": retryAfter,
			})
			return
		}
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":       "sandbox creation rate limit exceeded (10/hr per IP)",
			"retry_after": retryAfter,
		})
		return
	}

	randSuffix, err := crypto.RandomTokenHex(6)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate sandbox slug"})
		return
	}
	slug := "sb-" + randSuffix
	expiresAt := time.Now().UTC().Add(sandboxTTL)

	ep, err := h.repo.CreateSandboxEndpoint(ctx, slug, "Quick Capture Sandbox", expiresAt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create sandbox endpoint"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"id":             ep.ID,
		"slug":           ep.Slug,
		"name":           ep.Name,
		"is_sandbox":     ep.IsSandbox,
		"ingress_url":    fmt.Sprintf("%s/in/%s", h.ingressBaseURL, ep.Slug),
		"expires_at":     ep.ExpiresAt,
		"masked_headers": ep.MaskedHeaders,
	})
}
