package ingress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/sse"
)

const (
	SandboxMaxBodyBytes    int64 = 100 * 1024 // 100 KB
	SandboxMaxEvents             = 100
	SandboxRateLimitPerMin       = 30
)

// Store defines the persistence operations required by the ingress handler.
type Store interface {
	GetEndpointBySlug(ctx context.Context, slug string) (*db.Endpoint, error)
	CountEventsByEndpoint(ctx context.Context, endpointID string) (int, error)
	InsertEvent(ctx context.Context, ev *db.Event) error
}

// EventPublisher publishes captured event summaries for live SSE subscribers.
type EventPublisher interface {
	PublishEvent(ctx context.Context, endpointID string, summary db.EventSummary) error
}

// RedisEventPublisher publishes event summaries via Redis Pub/Sub.
type RedisEventPublisher struct {
	rdb *redis.Client
}

// NewRedisEventPublisher creates a RedisEventPublisher.
func NewRedisEventPublisher(rdb *redis.Client) *RedisEventPublisher {
	return &RedisEventPublisher{rdb: rdb}
}

func (p *RedisEventPublisher) PublishEvent(ctx context.Context, endpointID string, summary db.EventSummary) error {
	return sse.PublishEvent(ctx, p.rdb, endpointID, summary)
}

// Handler processes incoming webhook traffic at /in/:slug and optional wildcard subdomains.
type Handler struct {
	store              Store
	limiter            RateLimiter
	publisher          EventPublisher
	maxBodyBytes       int64
	eventRetentionDays int
}

// NewHandler creates an ingress Handler.
func NewHandler(store Store, limiter RateLimiter, publisher EventPublisher, maxBodyBytes int64, eventRetentionDays int) *Handler {
	if maxBodyBytes <= 0 {
		maxBodyBytes = 2 * 1024 * 1024
	}
	if eventRetentionDays <= 0 {
		eventRetentionDays = 7
	}
	return &Handler{
		store:              store,
		limiter:            limiter,
		publisher:          publisher,
		maxBodyBytes:       maxBodyBytes,
		eventRetentionDays: eventRetentionDays,
	}
}

// Handle routes ANY /in/:slug and ANY /in/:slug/*subpath.
func (h *Handler) Handle(c *gin.Context) {
	slug := c.Param("slug")
	subpath := c.Param("subpath")
	h.HandleIngress(c, slug, subpath)
}

// WildcardSubdomainMiddleware routes requests addressed to <slug>.<wildcardDomain>
// directly to the ingress handler when WILDCARD_INGRESS_DOMAIN is configured.
func WildcardSubdomainMiddleware(wildcardDomain string, h *Handler) gin.HandlerFunc {
	domain := strings.ToLower(strings.TrimSpace(wildcardDomain))
	if domain == "" {
		return func(c *gin.Context) { c.Next() }
	}
	suffix := "." + domain

	return func(c *gin.Context) {
		host := strings.ToLower(c.Request.Host)
		if stripped, _, err := net.SplitHostPort(host); err == nil {
			host = stripped
		}
		if strings.HasSuffix(host, suffix) {
			slug := strings.TrimSuffix(host, suffix)
			if slug != "" && !strings.Contains(slug, ".") {
				h.HandleIngress(c, slug, c.Request.URL.Path)
				c.Abort()
				return
			}
		}
		c.Next()
	}
}

// HandleIngress captures exact raw bytes, enforces limits, persists to Postgres, and publishes to SSE.
func (h *Handler) HandleIngress(c *gin.Context, slug, subpath string) {
	ctx := c.Request.Context()

	ep, err := h.store.GetEndpointBySlug(ctx, slug)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve endpoint"})
		return
	}

	// Enforce sandbox rate limit (30 req/min per IP) and max stored events (100).
	if ep.IsSandbox {
		if h.limiter != nil {
			rlKey := fmt.Sprintf("rl:sandbox:ingress:%s:%s", ep.ID, c.ClientIP())
			allowed, retryAfter, err := h.limiter.Allow(ctx, rlKey, SandboxRateLimitPerMin, time.Minute)
			if err == nil && !allowed {
				c.Header("Retry-After", strconv.Itoa(retryAfter))
				c.JSON(http.StatusTooManyRequests, gin.H{
					"error":       "sandbox rate limit exceeded (30 req/min)",
					"retry_after": retryAfter,
				})
				return
			}
		}

		count, err := h.store.CountEventsByEndpoint(ctx, ep.ID)
		if err == nil && count >= SandboxMaxEvents {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "sandbox event limit reached (100 events max)",
			})
			return
		}
	}

	// Enforce body size limit via io.LimitReader before buffering/persisting.
	bodyLimit := h.maxBodyBytes
	if ep.IsSandbox {
		bodyLimit = SandboxMaxBodyBytes
	}

	var rawBody []byte
	if c.Request.Body != nil {
		limited := io.LimitReader(c.Request.Body, bodyLimit+1)
		rawBody, err = io.ReadAll(limited)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
			return
		}
		if int64(len(rawBody)) > bodyLimit {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{
				"error":     "payload too large",
				"max_bytes": bodyLimit,
			})
			return
		}
	}

	expiresAt := time.Now().UTC().Add(time.Duration(h.eventRetentionDays) * 24 * time.Hour)
	if ep.IsSandbox && ep.ExpiresAt != nil {
		expiresAt = *ep.ExpiresAt
	}

	ev := &db.Event{
		EndpointID:    ep.ID,
		Method:        c.Request.Method,
		Subpath:       subpath,
		QueryString:   c.Request.URL.RawQuery,
		Headers:       StripHopByHopHeaders(c.Request.Header),
		RawBody:       rawBody,
		BodySizeBytes: len(rawBody),
		ContentType:   c.GetHeader("Content-Type"),
		SourceIP:      c.ClientIP(),
		DeliveryState: "captured",
		ExpiresAt:     expiresAt,
	}

	if err := h.store.InsertEvent(ctx, ev); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist event"})
		return
	}

	if h.publisher != nil {
		summary := db.EventSummary{
			ID:            ev.ID,
			EndpointID:    ev.EndpointID,
			Method:        ev.Method,
			Subpath:       ev.Subpath,
			QueryString:   ev.QueryString,
			BodySizeBytes: ev.BodySizeBytes,
			ContentType:   ev.ContentType,
			SourceIP:      ev.SourceIP,
			HMACVerified:  ev.HMACVerified,
			IsRedacted:    ev.IsRedacted,
			DeliveryState: ev.DeliveryState,
			ReceivedAt:    ev.ReceivedAt,
		}
		_ = h.publisher.PublishEvent(ctx, ep.ID, summary)
	}

	c.Header("X-HookTap-Event-Id", ev.ID)
	c.JSON(http.StatusOK, gin.H{
		"status":   "captured",
		"event_id": ev.ID,
	})
}
