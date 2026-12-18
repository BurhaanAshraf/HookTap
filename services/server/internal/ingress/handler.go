package ingress

import (
	"context"
	"encoding/base64"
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

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
	"github.com/hooktap/hooktap/services/server/internal/redaction"
	"github.com/hooktap/hooktap/services/server/internal/sse"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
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

// TunnelForwarder forwards captured webhook requests over an active CLI WebSocket tunnel.
type TunnelForwarder interface {
	Forward(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

// DeliveryStateUpdater updates an event's delivery_state after forwarding completes.
type DeliveryStateUpdater interface {
	UpdateEventDeliveryState(ctx context.Context, eventID, state string) error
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
	forwarder          TunnelForwarder
	stateUpdater       DeliveryStateUpdater
	buffer             tunnel.BufferStore
	cipher             *crypto.Cipher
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

// WithTunnelForwarder attaches a WebSocket TunnelForwarder and delivery state updater for non-sandbox endpoints.
func (h *Handler) WithTunnelForwarder(forwarder TunnelForwarder, stateUpdater DeliveryStateUpdater) *Handler {
	h.forwarder = forwarder
	h.stateUpdater = stateUpdater
	return h
}

// WithOfflineBuffer attaches a Redis BufferStore for queueing webhooks when a user endpoint's CLI is offline.
func (h *Handler) WithOfflineBuffer(buf tunnel.BufferStore) *Handler {
	h.buffer = buf
	return h
}

// WithCipher attaches the AES-256-GCM cipher used to decrypt endpoint HMAC secrets for ingress verification.
func (h *Handler) WithCipher(cipher *crypto.Cipher) *Handler {
	h.cipher = cipher
	return h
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

	headers := StripHopByHopHeaders(c.Request.Header)
	var hmacVerified *bool
	if !ep.IsSandbox && ep.HMACProvider != "" && ep.HMACProvider != htmac.ProviderNone && len(ep.EncryptedHMACSecret) > 0 && h.cipher != nil {
		if secret, decErr := h.cipher.Decrypt(ep.EncryptedHMACSecret); decErr == nil {
			headerName := ""
			if ep.HMACHeaderName != nil {
				headerName = *ep.HMACHeaderName
			}
			verified, vErr := htmac.Verify(ep.HMACProvider, headerName, secret, headers, rawBody)
			clear(secret)
			if vErr == nil {
				hmacVerified = &verified
			}
		}
	}

	contentType := c.GetHeader("Content-Type")
	storedBody := rawBody
	isRedacted := false
	if !ep.IsSandbox && len(ep.RedactJSONPaths) > 0 {
		storedBody, isRedacted = redaction.RedactJSON(contentType, rawBody, ep.RedactJSONPaths)
	}

	ev := &db.Event{
		EndpointID:    ep.ID,
		Method:        c.Request.Method,
		Subpath:       subpath,
		QueryString:   c.Request.URL.RawQuery,
		Headers:       headers,
		RawBody:       storedBody,
		BodySizeBytes: len(storedBody),
		ContentType:   contentType,
		SourceIP:      c.ClientIP(),
		HMACVerified:  hmacVerified,
		IsRedacted:    isRedacted,
		DeliveryState: "captured",
		ExpiresAt:     expiresAt,
	}

	if err := h.store.InsertEvent(ctx, ev); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist event"})
		return
	}

	// Quick Capture sandboxes (or ingress without a tunnel hub) remain capture-only.
	if ep.IsSandbox || h.forwarder == nil {
		h.publishSummary(ctx, ep.ID, ev)
		c.Header("X-HookTap-Event-Id", ev.ID)
		c.JSON(http.StatusOK, gin.H{
			"status":   "captured",
			"event_id": ev.ID,
		})
		return
	}

	// Non-sandbox user endpoint: forward live through the active CLI tunnel.
	// Forward original unredacted rawBody so localhost HMAC verification passes on live traffic,
	// while DB persistence, UI inspection, and replays use the redacted storedBody.
	// tunnel.Hub.Forward is the single owner of recording delivery_attempts for every outcome.
	reqFrame := tunnel.RequestFrame{
		Type:        tunnel.FrameTypeHTTPRequest,
		EventID:     ev.ID,
		TriggerType: "live",
		Method:      ev.Method,
		Subpath:     ev.Subpath,
		QueryString: ev.QueryString,
		Headers:     ev.Headers,
		BodyB64:     base64.StdEncoding.EncodeToString(rawBody),
	}

	res, fwdErr := h.forwarder.Forward(ctx, ep.ID, reqFrame)
	if fwdErr != nil {
		h.handleForwardError(c, ctx, ep, ev, fwdErr)
		return
	}

	newState := "delivered"
	if res.AttemptStatus != "success" {
		newState = "failed"
	}
	ev.DeliveryState = newState
	h.updateDeliveryState(ctx, ev.ID, newState)
	h.publishSummary(ctx, ep.ID, ev)

	// Write sanitized response headers and exact raw response body back to the external webhook caller.
	outHeaders := c.Writer.Header()
	for k, vals := range res.Headers {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			outHeaders.Add(k, v)
		}
	}
	outHeaders.Set("X-HookTap-Event-Id", ev.ID)
	statusCode := res.StatusCode
	if statusCode < 200 || statusCode > 599 {
		statusCode = http.StatusBadGateway
	}
	c.Writer.WriteHeader(statusCode)
	if len(res.Body) > 0 && c.Request.Method != http.MethodHead && statusCode != http.StatusNoContent && statusCode != http.StatusNotModified {
		_, _ = c.Writer.Write(res.Body)
	}
}

func (h *Handler) handleForwardError(c *gin.Context, ctx context.Context, ep *db.Endpoint, ev *db.Event, fwdErr error) {
	c.Header("X-HookTap-Event-Id", ev.ID)

	switch {
	case errors.Is(fwdErr, tunnel.ErrTunnelOffline):
		code := int(ep.OfflineStatusCode)
		if code != http.StatusAccepted && code != http.StatusServiceUnavailable {
			code = http.StatusAccepted
		}
		if h.buffer != nil {
			bufCtx, bufCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			pushErr := h.buffer.Push(bufCtx, ep.ID, ev.ID)
			bufCancel()
			if pushErr == nil {
				ev.DeliveryState = "buffered"
				h.updateDeliveryState(ctx, ev.ID, "buffered")
				h.publishSummary(ctx, ep.ID, ev)
				c.Header("X-HookTap-Status", "buffered")
				c.JSON(code, gin.H{
					"status":   "buffered",
					"event_id": ev.ID,
				})
				return
			}
		}
		h.publishSummary(ctx, ep.ID, ev)
		c.Header("X-HookTap-Status", "offline")
		c.JSON(code, gin.H{
			"status":   "offline",
			"event_id": ev.ID,
		})
	case errors.Is(fwdErr, tunnel.ErrForwardTimeout):
		ev.DeliveryState = "failed"
		h.updateDeliveryState(ctx, ev.ID, "failed")
		h.publishSummary(ctx, ep.ID, ev)
		c.JSON(http.StatusGatewayTimeout, gin.H{
			"error":    "gateway timeout waiting for local tunnel target",
			"event_id": ev.ID,
		})
	case errors.Is(fwdErr, tunnel.ErrTunnelSaturated):
		ev.DeliveryState = "failed"
		h.updateDeliveryState(ctx, ev.ID, "failed")
		h.publishSummary(ctx, ep.ID, ev)
		c.Header("Retry-After", "1")
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":    "tunnel saturated: max concurrent requests exceeded",
			"event_id": ev.ID,
		})
	default:
		ev.DeliveryState = "failed"
		h.updateDeliveryState(ctx, ev.ID, "failed")
		h.publishSummary(ctx, ep.ID, ev)
		c.JSON(http.StatusBadGateway, gin.H{
			"error":    "bad gateway: local tunnel forward failed",
			"event_id": ev.ID,
		})
	}
}

func (h *Handler) updateDeliveryState(ctx context.Context, eventID, state string) {
	if h.stateUpdater == nil {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = h.stateUpdater.UpdateEventDeliveryState(saveCtx, eventID, state)
}

func (h *Handler) publishSummary(ctx context.Context, endpointID string, ev *db.Event) {
	if h.publisher == nil {
		return
	}
	pubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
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
	_ = h.publisher.PublishEvent(pubCtx, endpointID, summary)
}
