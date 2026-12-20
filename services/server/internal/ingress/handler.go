package ingress

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
	"github.com/hooktap/hooktap/services/server/internal/redaction"
	"github.com/hooktap/hooktap/services/server/internal/sse"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

const (
	SandboxMaxBodyBytes    int64 = 100 * 1024 // 100 KB
	SandboxMaxEvents             = 100
	SandboxRateLimitPerMin       = 30

	DefaultIngressRateLimitPerEndpointPerMin = 600
	DefaultIngressRateLimitPerIPPerMin       = 120
	DefaultMaxEventsPerEndpointPerDay        = 10000
	IngressDailyCapTTL                       = 48 * time.Hour
	DefaultStripeTimestampTolerance          = 300 * time.Second

	ingressSandboxCSP    = "sandbox; default-src 'none'"
	neutralizedMediaType = "text/plain; charset=utf-8"
)

// activeContentMediaTypes lists MIME types capable of active browser execution or scripting
// when rendered inline; these are rewritten to text/plain; charset=utf-8 on /in/* responses
// while preserving exact raw response body bytes.
var activeContentMediaTypes = map[string]struct{}{
	"text/html":             {},
	"application/xhtml+xml": {},
	"image/svg+xml":         {},
	"text/xml":              {},
	"application/xml":       {},
}

// Store defines the persistence operations required by the ingress handler.
type Store interface {
	GetEndpointBySlug(ctx context.Context, slug string) (*db.Endpoint, error)
	InsertEvent(ctx context.Context, ev *db.Event) error
	InsertEventWithCap(ctx context.Context, ev *db.Event, maxEvents int) error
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
	store                      Store
	limiter                    RateLimiter
	publisher                  EventPublisher
	forwarder                  TunnelForwarder
	stateUpdater               DeliveryStateUpdater
	buffer                     tunnel.BufferStore
	cipher                     *crypto.Cipher
	maxBodyBytes               int64
	eventRetentionDays         int
	ingressPublicDomain        string
	wildcardIngressDomain      string
	rateLimitPerEndpointPerMin int
	rateLimitPerIPPerMin       int
	maxEventsPerEndpointPerDay int
	stripeTolerance            time.Duration
	now                        func() time.Time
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
		store:                      store,
		limiter:                    limiter,
		publisher:                  publisher,
		maxBodyBytes:               maxBodyBytes,
		eventRetentionDays:         eventRetentionDays,
		rateLimitPerEndpointPerMin: DefaultIngressRateLimitPerEndpointPerMin,
		rateLimitPerIPPerMin:       DefaultIngressRateLimitPerIPPerMin,
		maxEventsPerEndpointPerDay: DefaultMaxEventsPerEndpointPerDay,
		stripeTolerance:            DefaultStripeTimestampTolerance,
		now:                        time.Now,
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

// WithIngressHostGuard restricts ingress requests to publicDomain (and optional wildcardDomain)
// when publicDomain is non-empty, returning 404 on mismatched Host headers.
func (h *Handler) WithIngressHostGuard(publicDomain, wildcardDomain string) *Handler {
	h.ingressPublicDomain = normalizeHostConfig(publicDomain)
	h.wildcardIngressDomain = normalizeHostConfig(wildcardDomain)
	return h
}

// WithIngressLimits configures per-endpoint/min, per-IP/min, and daily UTC event caps
// for non-sandbox endpoints. Non-positive values keep the safe defaults.
func (h *Handler) WithIngressLimits(perEndpointPerMin, perIPPerMin, maxEventsPerDay int) *Handler {
	if perEndpointPerMin > 0 {
		h.rateLimitPerEndpointPerMin = perEndpointPerMin
	}
	if perIPPerMin > 0 {
		h.rateLimitPerIPPerMin = perIPPerMin
	}
	if maxEventsPerDay > 0 {
		h.maxEventsPerEndpointPerDay = maxEventsPerDay
	}
	return h
}

// WithStripeTimestampTolerance sets the allowed past/future clock skew for Stripe-Signature
// timestamps on live ingress. A zero (or negative) duration disables the timestamp age check.
func (h *Handler) WithStripeTimestampTolerance(tol time.Duration) *Handler {
	if tol <= 0 {
		h.stripeTolerance = 0
		return h
	}
	h.stripeTolerance = tol
	return h
}

// WithClock overrides the clock used for daily UTC bucket keys, Stripe tolerance, and Retry-After calculation.
func (h *Handler) WithClock(fn func() time.Time) *Handler {
	if fn != nil {
		h.now = fn
	}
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
	// Force a safe browsing context on every /in/* response (captured, buffered, live, or error).
	applyIngressSafetyHeaders(c.Writer.Header())

	if !h.isAllowedIngressHost(c.Request.Host) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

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

	// Enforce ingress rate limits and caps BEFORE reading c.Request.Body or writing to Postgres.
	if ep.IsSandbox {
		if h.limiter != nil {
			rlKey := fmt.Sprintf("rl:sandbox:ingress:%s:%s", ep.ID, c.ClientIP())
			allowed, retryAfter, _ := ratelimit.AllowOrDeny(ctx, h.limiter, rlKey, SandboxRateLimitPerMin, time.Minute, false)
			if !allowed {
				c.Header("Retry-After", strconv.Itoa(retryAfter))
				c.JSON(http.StatusTooManyRequests, gin.H{
					"error":       "sandbox rate limit exceeded (30 req/min)",
					"retry_after": retryAfter,
				})
				return
			}
		}
	} else if !h.enforceNonSandboxLimits(c, ctx, ep.ID) {
		return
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
	if ep.IsSandbox {
		maskSensitiveHeaders(headers, ep.MaskedHeaders)
	}
	hmacVerified, hmacRejectReason := h.verifyIngressHMAC(ep, headers, rawBody)
	if hmacRejectReason != "" {
		log.Printf("ingress: rejecting webhook for endpoint id=%q slug=%q: hmac enforcement failed (%s)", ep.ID, ep.Slug, hmacRejectReason)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid webhook signature"})
		return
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

	if ep.IsSandbox {
		if err := h.store.InsertEventWithCap(ctx, ev, SandboxMaxEvents); err != nil {
			if errors.Is(err, db.ErrSandboxEventCapReached) {
				c.JSON(http.StatusTooManyRequests, gin.H{
					"error": "sandbox event limit reached (100 events max)",
				})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist event"})
			return
		}
	} else if err := h.store.InsertEvent(ctx, ev); err != nil {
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
	sanitized := SanitizeResponseHeaders(res.Headers)
	neutralizeActiveContentType(sanitized)

	outHeaders := c.Writer.Header()
	hasUpstreamCacheControl := false
	for _, v := range sanitized.Values("Cache-Control") {
		if strings.TrimSpace(v) != "" {
			hasUpstreamCacheControl = true
			break
		}
	}
	if hasUpstreamCacheControl {
		outHeaders.Del("Cache-Control")
	}
	for k, vals := range sanitized {
		if strings.EqualFold(k, "Cache-Control") && !hasUpstreamCacheControl {
			continue
		}
		for _, v := range vals {
			outHeaders.Add(k, v)
		}
	}
	// Unconditionally enforce safe browsing context headers, overriding any upstream values.
	applyIngressSafetyHeaders(outHeaders)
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

func (h *Handler) verifyIngressHMAC(ep *db.Endpoint, headers map[string][]string, rawBody []byte) (hmacVerified *bool, rejectReason string) {
	if ep.IsSandbox {
		return nil, ""
	}

	provider := strings.ToLower(strings.TrimSpace(ep.HMACProvider))
	if !ep.HMACEnforce {
		if provider == "" || provider == htmac.ProviderNone || len(ep.EncryptedHMACSecret) == 0 || h.cipher == nil {
			return nil, ""
		}
		secret, decErr := h.cipher.Decrypt(ep.EncryptedHMACSecret)
		if decErr != nil {
			return nil, ""
		}
		defer clear(secret)

		headerName := ""
		if ep.HMACHeaderName != nil {
			headerName = *ep.HMACHeaderName
		}
		verified, vErr := htmac.VerifyWithOptions(provider, headerName, secret, headers, rawBody, htmac.VerifyOptions{
			Now:             h.now(),
			StripeTolerance: h.stripeTolerance,
		})
		if vErr == nil {
			return &verified, ""
		}
		return nil, ""
	}

	// Strict enforcement mode: fail closed on any missing/undecryptable config, error, or invalid signature.
	if provider == "" || provider == htmac.ProviderNone {
		return nil, "provider_not_configured"
	}
	if len(ep.EncryptedHMACSecret) == 0 {
		return nil, "secret_not_configured"
	}
	if h.cipher == nil {
		return nil, "cipher_not_configured"
	}
	secret, decErr := h.cipher.Decrypt(ep.EncryptedHMACSecret)
	if decErr != nil {
		return nil, "secret_decrypt_failed"
	}
	defer clear(secret)

	headerName := ""
	if ep.HMACHeaderName != nil {
		headerName = *ep.HMACHeaderName
	}
	verified, vErr := htmac.VerifyWithOptions(provider, headerName, secret, headers, rawBody, htmac.VerifyOptions{
		Now:             h.now(),
		StripeTolerance: h.stripeTolerance,
	})
	if vErr != nil {
		return nil, "verify_error"
	}
	if !verified {
		return nil, "signature_mismatch"
	}
	return &verified, ""
}

var defaultSandboxMaskedHeaders = []string{"authorization", "cookie", "x-api-key"}

func maskSensitiveHeaders(headers map[string][]string, maskedNames []string) {
	if len(headers) == 0 {
		return
	}
	names := maskedNames
	if len(names) == 0 {
		names = defaultSandboxMaskedHeaders
	}
	maskedSet := make(map[string]struct{}, len(names))
	for _, name := range names {
		if norm := strings.ToLower(strings.TrimSpace(name)); norm != "" {
			maskedSet[norm] = struct{}{}
		}
	}
	for k := range headers {
		if _, shouldMask := maskedSet[strings.ToLower(k)]; shouldMask {
			headers[k] = []string{"[MASKED]"}
		}
	}
}

func (h *Handler) enforceNonSandboxLimits(c *gin.Context, ctx context.Context, endpointID string) bool {
	if h.limiter == nil {
		return true
	}

	// 1. Per-IP per-minute limit checked first so a single abusive IP cannot exhaust
	//    the endpoint's shared minute quota or daily storage cap for legitimate senders.
	ipKey := fmt.Sprintf("rl:ingress:ip:%s:%s", endpointID, c.ClientIP())
	allowed, retryAfter, _ := ratelimit.AllowOrDeny(ctx, h.limiter, ipKey, h.rateLimitPerIPPerMin, time.Minute, false)
	if !allowed {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":       fmt.Sprintf("endpoint per-IP rate limit exceeded (%d req/min)", h.rateLimitPerIPPerMin),
			"retry_after": retryAfter,
		})
		return false
	}

	// 2. Per-endpoint per-minute limit.
	epKey := fmt.Sprintf("rl:ingress:ep:%s", endpointID)
	allowed, retryAfter, _ = ratelimit.AllowOrDeny(ctx, h.limiter, epKey, h.rateLimitPerEndpointPerMin, time.Minute, false)
	if !allowed {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":       fmt.Sprintf("endpoint rate limit exceeded (%d req/min)", h.rateLimitPerEndpointPerMin),
			"retry_after": retryAfter,
		})
		return false
	}

	// 3. Per-endpoint daily UTC event storage cap using the same atomic Lua INCR + self-healing EXPIRE (48h TTL).
	nowUTC := h.now().UTC()
	dailyKey := fmt.Sprintf("rl:ingress:daily:%s:%s", endpointID, nowUTC.Format("2006-01-02"))
	allowed, _, _ = ratelimit.AllowOrDeny(ctx, h.limiter, dailyKey, h.maxEventsPerEndpointPerDay, IngressDailyCapTTL, false)
	if !allowed {
		dailyRetryAfter := secondsUntilNextUTCMidnight(nowUTC)
		c.Header("Retry-After", strconv.Itoa(dailyRetryAfter))
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":       fmt.Sprintf("endpoint daily event cap exceeded (%d events/day)", h.maxEventsPerEndpointPerDay),
			"retry_after": dailyRetryAfter,
		})
		return false
	}

	return true
}

func secondsUntilNextUTCMidnight(now time.Time) int {
	utc := now.UTC()
	nextMidnight := time.Date(utc.Year(), utc.Month(), utc.Day()+1, 0, 0, 0, 0, time.UTC)
	sec := int(math.Ceil(nextMidnight.Sub(utc).Seconds()))
	if sec < 1 {
		return 1
	}
	return sec
}

func applyIngressSafetyHeaders(h http.Header) {
	h.Set("Content-Security-Policy", ingressSandboxCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if strings.TrimSpace(h.Get("Cache-Control")) == "" {
		h.Set("Cache-Control", "no-store")
	}
}

func isActiveContentType(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		// Browsers may still honor the base MIME type even when parameters are malformed.
		base := strings.ToLower(strings.TrimSpace(strings.Split(trimmed, ";")[0]))
		_, active := activeContentMediaTypes[base]
		return active
	}
	_, active := activeContentMediaTypes[strings.ToLower(mediaType)]
	return active
}

func neutralizeActiveContentType(h http.Header) {
	for _, ct := range h.Values("Content-Type") {
		if isActiveContentType(ct) {
			h.Set("Content-Type", neutralizedMediaType)
			return
		}
	}
}

func (h *Handler) isAllowedIngressHost(reqHost string) bool {
	if h.ingressPublicDomain == "" {
		return true
	}
	host := normalizeRequestHost(reqHost)
	if host == "" {
		return false
	}
	if host == h.ingressPublicDomain {
		return true
	}
	if h.wildcardIngressDomain != "" {
		if host == h.wildcardIngressDomain {
			return true
		}
		suffix := "." + h.wildcardIngressDomain
		if strings.HasSuffix(host, suffix) {
			slug := strings.TrimSuffix(host, suffix)
			if slug != "" && !strings.Contains(slug, ".") {
				return true
			}
		}
	}
	return false
}

func normalizeRequestHost(rawHost string) string {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	if host == "" {
		return ""
	}
	if stripped, _, err := net.SplitHostPort(host); err == nil {
		host = stripped
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return host
}

func normalizeHostConfig(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimRight(u.Hostname(), "."))
		}
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if stripped, _, err := net.SplitHostPort(s); err == nil {
		s = stripped
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "."))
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
