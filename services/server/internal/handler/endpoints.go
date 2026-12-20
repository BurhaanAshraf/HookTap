package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/redaction"
)

var (
	slugRegex     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{6,61}[a-z0-9]$`)
	reservedSlugs = map[string]struct{}{
		"api":       {},
		"in":        {},
		"auth":      {},
		"ws":        {},
		"healthz":   {},
		"dashboard": {},
		"device":    {},
		"www":       {},
		"admin":     {},
	}
	validHMACProviders = map[string]struct{}{
		"none":     {},
		"github":   {},
		"stripe":   {},
		"razorpay": {},
		"generic":  {},
	}
	defaultMaskedHeaders = []string{"authorization", "cookie", "x-api-key"}
)

// EndpointStore defines persistence operations for Endpoint CRUD.
type EndpointStore interface {
	ListEndpointsByUser(ctx context.Context, userID string) ([]*db.Endpoint, error)
	GetEndpointByID(ctx context.Context, id string) (*db.Endpoint, error)
	CreateEndpoint(ctx context.Context, p db.CreateEndpointParams) (*db.Endpoint, error)
	UpdateEndpoint(ctx context.Context, p db.UpdateEndpointParams) (*db.Endpoint, error)
	DeleteEndpoint(ctx context.Context, id, userID string) error
}

// TunnelStatusChecker queries live CLI tunnel online/offline presence.
type TunnelStatusChecker interface {
	IsOnline(ctx context.Context, endpointID string) bool
	OnlineMap(ctx context.Context, endpointIDs []string) map[string]bool
}

// BufferLenChecker queries per-endpoint offline buffered event counts.
type BufferLenChecker interface {
	Len(ctx context.Context, endpointID string) (int64, error)
	LenMap(ctx context.Context, endpointIDs []string) (map[string]int64, error)
}

// TunnelDisconnector evicts an active CLI WebSocket tunnel (e.g. when an endpoint is deleted).
type TunnelDisconnector interface {
	DisconnectEndpoint(endpointID string)
}

// BufferClearer deletes an endpoint's Redis offline buffer queue.
type BufferClearer interface {
	Clear(ctx context.Context, endpointID string) error
}

// EndpointResponse is the public API DTO; it never exposes encrypted_hmac_secret or plaintext secret.
type EndpointResponse struct {
	ID                string     `json:"id"`
	Slug              string     `json:"slug"`
	Name              string     `json:"name"`
	IngressURL        string     `json:"ingress_url"`
	IsSandbox         bool       `json:"is_sandbox"`
	TunnelOnline      bool       `json:"tunnel_online"`
	BufferedCount     int64      `json:"buffered_count"`
	OfflineStatusCode int16      `json:"offline_status_code"`
	HMACProvider      string     `json:"hmac_provider"`
	HMACHeaderName    *string    `json:"hmac_header_name,omitempty"`
	HasHMACSecret     bool       `json:"has_hmac_secret"`
	HMACEnforce       bool       `json:"hmac_enforce"`
	RedactJSONPaths   []string   `json:"redact_json_paths"`
	MaskedHeaders     []string   `json:"masked_headers"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// EndpointsHandler handles authenticated Endpoint CRUD.
type EndpointsHandler struct {
	store              EndpointStore
	cipher             *crypto.Cipher
	ingressBaseURL     string
	tunnelStatus       TunnelStatusChecker
	tunnelDisconnector TunnelDisconnector
	bufferCounter      BufferLenChecker
	bufferClearer      BufferClearer
}

// NewEndpointsHandler creates an EndpointsHandler.
func NewEndpointsHandler(store EndpointStore, cipher *crypto.Cipher, ingressBaseURL string) *EndpointsHandler {
	return &EndpointsHandler{
		store:          store,
		cipher:         cipher,
		ingressBaseURL: strings.TrimRight(ingressBaseURL, "/"),
	}
}

// WithTunnelStatus attaches a live TunnelStatusChecker to populate tunnel_online fields.
func (h *EndpointsHandler) WithTunnelStatus(checker TunnelStatusChecker) *EndpointsHandler {
	h.tunnelStatus = checker
	return h
}

// WithBufferCounter attaches a BufferLenChecker to populate buffered_count fields.
func (h *EndpointsHandler) WithBufferCounter(counter BufferLenChecker) *EndpointsHandler {
	h.bufferCounter = counter
	return h
}

// WithTunnelDisconnector attaches a TunnelDisconnector invoked when endpoints are deleted.
func (h *EndpointsHandler) WithTunnelDisconnector(d TunnelDisconnector) *EndpointsHandler {
	h.tunnelDisconnector = d
	return h
}

// WithBufferClearer attaches a BufferClearer invoked when endpoints are deleted.
func (h *EndpointsHandler) WithBufferClearer(c BufferClearer) *EndpointsHandler {
	h.bufferClearer = c
	return h
}

func (h *EndpointsHandler) toDTO(ep *db.Endpoint, online bool, bufferedCount int64) EndpointResponse {
	redact := ep.RedactJSONPaths
	if redact == nil {
		redact = []string{}
	}
	masked := ep.MaskedHeaders
	if masked == nil {
		masked = []string{}
	}
	return EndpointResponse{
		ID:                ep.ID,
		Slug:              ep.Slug,
		Name:              ep.Name,
		IngressURL:        fmt.Sprintf("%s/in/%s", h.ingressBaseURL, ep.Slug),
		IsSandbox:         ep.IsSandbox,
		TunnelOnline:      online,
		BufferedCount:     bufferedCount,
		OfflineStatusCode: ep.OfflineStatusCode,
		HMACProvider:      ep.HMACProvider,
		HMACHeaderName:    ep.HMACHeaderName,
		HasHMACSecret:     len(ep.EncryptedHMACSecret) > 0,
		HMACEnforce:       ep.HMACEnforce,
		RedactJSONPaths:   redact,
		MaskedHeaders:     masked,
		ExpiresAt:         ep.ExpiresAt,
		CreatedAt:         ep.CreatedAt,
		UpdatedAt:         ep.UpdatedAt,
	}
}

// List handles GET /api/v1/endpoints.
func (h *EndpointsHandler) List(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	eps, err := h.store.ListEndpointsByUser(c.Request.Context(), user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list endpoints"})
		return
	}

	var onlineMap map[string]bool
	var bufMap map[string]int64
	if len(eps) > 0 {
		ids := make([]string, len(eps))
		for i, ep := range eps {
			ids[i] = ep.ID
		}
		if h.tunnelStatus != nil {
			onlineMap = h.tunnelStatus.OnlineMap(c.Request.Context(), ids)
		}
		if h.bufferCounter != nil {
			if m, bErr := h.bufferCounter.LenMap(c.Request.Context(), ids); bErr == nil {
				bufMap = m
			}
		}
	}

	out := make([]EndpointResponse, 0, len(eps))
	for _, ep := range eps {
		out = append(out, h.toDTO(ep, onlineMap[ep.ID], bufMap[ep.ID]))
	}
	c.JSON(http.StatusOK, gin.H{"endpoints": out})
}

// Create handles POST /api/v1/endpoints.
func (h *EndpointsHandler) Create(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	var req struct {
		Name              string   `json:"name"`
		Slug              string   `json:"slug"`
		OfflineStatusCode *int16   `json:"offline_status_code"`
		HMACProvider      string   `json:"hmac_provider"`
		HMACHeaderName    *string  `json:"hmac_header_name"`
		HMACSecret        *string  `json:"hmac_secret"`
		HMACEnforce       bool     `json:"hmac_enforce"`
		RedactJSONPaths   []string `json:"redact_json_paths"`
		MaskedHeaders     []string `json:"masked_headers"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is required"})
		return
	}

	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if slug == "" {
		randHex, err := crypto.RandomTokenHex(6)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate slug"})
			return
		}
		slug = "ep-" + randHex
	} else if err := validateSlug(slug); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	offlineCode := int16(202)
	if req.OfflineStatusCode != nil {
		if *req.OfflineStatusCode != 202 && *req.OfflineStatusCode != 503 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "offline_status_code must be 202 or 503"})
			return
		}
		offlineCode = *req.OfflineStatusCode
	}

	provider := strings.ToLower(strings.TrimSpace(req.HMACProvider))
	if provider == "" {
		provider = "none"
	}
	if _, valid := validHMACProviders[provider]; !valid {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid hmac_provider"})
		return
	}

	headerName := normalizeOptionalHeader(req.HMACHeaderName)
	if headerName != nil {
		if err := validateHMACHeaderName(*headerName); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	hasSecret := req.HMACSecret != nil && *req.HMACSecret != ""
	if err := validateHMACEnforce(req.HMACEnforce, provider, hasSecret, headerName); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var encSecret []byte
	if hasSecret {
		var err error
		encSecret, err = h.cipher.Encrypt([]byte(*req.HMACSecret))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt hmac_secret"})
			return
		}
	}

	if len(req.RedactJSONPaths) > 0 {
		if err := redaction.ValidatePaths(req.RedactJSONPaths); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	masked := req.MaskedHeaders
	if masked == nil {
		masked = defaultMaskedHeaders
	}

	ep, err := h.store.CreateEndpoint(c.Request.Context(), db.CreateEndpointParams{
		UserID:              user.ID,
		Slug:                slug,
		Name:                name,
		OfflineStatusCode:   offlineCode,
		HMACProvider:        provider,
		HMACHeaderName:      headerName,
		EncryptedHMACSecret: encSecret,
		HMACEnforce:         req.HMACEnforce,
		RedactJSONPaths:     req.RedactJSONPaths,
		MaskedHeaders:       masked,
	})
	if err != nil {
		if errors.Is(err, db.ErrSlugTaken) {
			c.JSON(http.StatusConflict, gin.H{"error": "slug is already taken"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create endpoint"})
		return
	}

	c.JSON(http.StatusCreated, h.toDTO(ep, false, 0))
}

// GetByID handles GET /api/v1/endpoints/:id.
func (h *EndpointsHandler) GetByID(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	ep, err := h.store.GetEndpointByID(c.Request.Context(), c.Param("id"))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) || errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load endpoint"})
		return
	}
	if ep.IsSandbox || ep.UserID == nil || *ep.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
		return
	}

	online := false
	if h.tunnelStatus != nil {
		online = h.tunnelStatus.IsOnline(c.Request.Context(), ep.ID)
	}
	var bufCount int64
	if h.bufferCounter != nil {
		if n, bErr := h.bufferCounter.Len(c.Request.Context(), ep.ID); bErr == nil {
			bufCount = n
		}
	}
	c.JSON(http.StatusOK, h.toDTO(ep, online, bufCount))
}

// Patch handles PATCH /api/v1/endpoints/:id.
// hmac_secret uses *string semantics: omitted (nil) preserves existing secret, explicit "" clears it.
func (h *EndpointsHandler) Patch(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	ctx := c.Request.Context()
	ep, err := h.store.GetEndpointByID(ctx, c.Param("id"))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) || errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load endpoint"})
		return
	}
	if ep.IsSandbox || ep.UserID == nil || *ep.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
		return
	}

	var req struct {
		Name              *string  `json:"name"`
		OfflineStatusCode *int16   `json:"offline_status_code"`
		HMACProvider      *string  `json:"hmac_provider"`
		HMACHeaderName    *string  `json:"hmac_header_name"`
		HMACSecret        *string  `json:"hmac_secret"`
		HMACEnforce       *bool    `json:"hmac_enforce"`
		RedactJSONPaths   []string `json:"redact_json_paths"`
		MaskedHeaders     []string `json:"masked_headers"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		if isMaxBytesError(err) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	name := ep.Name
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "name cannot be empty"})
			return
		}
		name = trimmed
	}

	offlineCode := ep.OfflineStatusCode
	if req.OfflineStatusCode != nil {
		if *req.OfflineStatusCode != 202 && *req.OfflineStatusCode != 503 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "offline_status_code must be 202 or 503"})
			return
		}
		offlineCode = *req.OfflineStatusCode
	}

	provider := ep.HMACProvider
	if req.HMACProvider != nil {
		p := strings.ToLower(strings.TrimSpace(*req.HMACProvider))
		if _, valid := validHMACProviders[p]; !valid {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid hmac_provider"})
			return
		}
		provider = p
	}

	headerName := ep.HMACHeaderName
	if req.HMACHeaderName != nil {
		headerName = normalizeOptionalHeader(req.HMACHeaderName)
		if headerName != nil {
			if err := validateHMACHeaderName(*headerName); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}
	}

	hmacEnforce := ep.HMACEnforce
	if req.HMACEnforce != nil {
		hmacEnforce = *req.HMACEnforce
	}

	// Evaluate effective post-change state before encrypting or persisting.
	effectiveHasSecret := len(ep.EncryptedHMACSecret) > 0
	if req.HMACSecret != nil {
		effectiveHasSecret = *req.HMACSecret != ""
	}
	if err := validateHMACEnforce(hmacEnforce, provider, effectiveHasSecret, headerName); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// *string semantics: nil preserves existing secret, "" clears it, non-empty encrypts new secret.
	encSecret := ep.EncryptedHMACSecret
	if req.HMACSecret != nil {
		if *req.HMACSecret == "" {
			encSecret = nil
		} else {
			var encErr error
			encSecret, encErr = h.cipher.Encrypt([]byte(*req.HMACSecret))
			if encErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt hmac_secret"})
				return
			}
		}
	}

	redactPaths := ep.RedactJSONPaths
	if req.RedactJSONPaths != nil {
		if err := redaction.ValidatePaths(req.RedactJSONPaths); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		redactPaths = req.RedactJSONPaths
	}

	maskedHeaders := ep.MaskedHeaders
	if req.MaskedHeaders != nil {
		maskedHeaders = req.MaskedHeaders
	}

	updated, err := h.store.UpdateEndpoint(ctx, db.UpdateEndpointParams{
		ID:                  ep.ID,
		UserID:              user.ID,
		Name:                name,
		OfflineStatusCode:   offlineCode,
		HMACProvider:        provider,
		HMACHeaderName:      headerName,
		EncryptedHMACSecret: encSecret,
		HMACEnforce:         hmacEnforce,
		RedactJSONPaths:     redactPaths,
		MaskedHeaders:       maskedHeaders,
	})
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update endpoint"})
		return
	}

	online := false
	if h.tunnelStatus != nil {
		online = h.tunnelStatus.IsOnline(ctx, updated.ID)
	}
	var bufCount int64
	if h.bufferCounter != nil {
		if n, bErr := h.bufferCounter.Len(ctx, updated.ID); bErr == nil {
			bufCount = n
		}
	}
	c.JSON(http.StatusOK, h.toDTO(updated, online, bufCount))
}

// Delete handles DELETE /api/v1/endpoints/:id.
func (h *EndpointsHandler) Delete(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	endpointID := c.Param("id")
	if err := h.store.DeleteEndpoint(c.Request.Context(), endpointID, user.ID); err != nil {
		if errors.Is(err, db.ErrNotFound) || errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete endpoint"})
		return
	}

	// Evict any active CLI tunnel and clean up buffered queue keys for the deleted endpoint.
	if h.tunnelDisconnector != nil {
		h.tunnelDisconnector.DisconnectEndpoint(endpointID)
	}
	if h.bufferClearer != nil {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 2*time.Second)
		_ = h.bufferClearer.Clear(cleanCtx, endpointID)
		cancel()
	}

	c.Status(http.StatusNoContent)
}

func validateSlug(slug string) error {
	if _, blocked := reservedSlugs[slug]; blocked {
		return fmt.Errorf("slug %q is reserved", slug)
	}
	if !slugRegex.MatchString(slug) {
		return errors.New("slug must be 8-63 lowercase DNS-safe characters (a-z, 0-9, internal hyphens)")
	}
	return nil
}

func validateHMACEnforce(enforce bool, provider string, hasSecret bool, headerName *string) error {
	if !enforce {
		return nil
	}
	if provider == "" || provider == "none" {
		return errors.New("hmac_enforce requires hmac_provider other than none")
	}
	if !hasSecret {
		return errors.New("hmac_enforce requires a configured hmac_secret")
	}
	if provider == "generic" && (headerName == nil || strings.TrimSpace(*headerName) == "") {
		return errors.New("hmac_enforce with generic provider requires hmac_header_name")
	}
	return nil
}

func normalizeOptionalHeader(v *string) *string {
	if v == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*v)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

var forbiddenHMACHeaders = map[string]struct{}{
	"host":                {},
	"content-length":      {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

// validateHMACHeaderName ensures hmac_header_name is a valid RFC 9110 HTTP token (tchar)
// and does not collide with Host, Content-Length, or hop-by-hop headers.
func validateHMACHeaderName(name string) error {
	if len(name) == 0 || len(name) > 128 {
		return errors.New("hmac_header_name must be 1-128 characters")
	}
	for i := 0; i < len(name); i++ {
		if !isHTTPTokenChar(name[i]) {
			return errors.New("hmac_header_name contains invalid HTTP header characters")
		}
	}
	if _, forbidden := forbiddenHMACHeaders[strings.ToLower(name)]; forbidden {
		return fmt.Errorf("hmac_header_name %q is not allowed", name)
	}
	return nil
}

func isHTTPTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}
