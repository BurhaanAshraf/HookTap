package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

// ReplayStore defines persistence operations required by ReplaysHandler.
type ReplayStore interface {
	GetEventByID(ctx context.Context, id string) (*db.Event, *db.Endpoint, error)
	ListDeliveryAttemptsByEvent(ctx context.Context, eventID string) ([]*db.DeliveryAttempt, error)
}

// ReplayForwarder forwards replayed webhooks through an active CLI WebSocket tunnel.
type ReplayForwarder interface {
	IsOnline(ctx context.Context, endpointID string) bool
	Forward(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

// AttemptResponse is the public JSON DTO for a delivery_attempts record.
type AttemptResponse struct {
	ID                 string              `json:"id"`
	EventID            string              `json:"event_id"`
	EndpointID         string              `json:"endpoint_id"`
	TriggerType        string              `json:"trigger_type"`
	Status             string              `json:"status"`
	ResponseStatusCode *int                `json:"response_status_code,omitempty"`
	ResponseHeaders    map[string][]string `json:"response_headers,omitempty"`
	ResponseBody       string              `json:"response_body"`
	ResponseBodyB64    string              `json:"response_body_b64"`
	IsBinary           bool                `json:"is_binary"`
	DurationMS         int                 `json:"duration_ms"`
	ErrorMessage       *string             `json:"error_message,omitempty"`
	AttemptedAt        time.Time           `json:"attempted_at"`
}

// ReplaysHandler serves POST /api/v1/events/:id/replay and GET /api/v1/events/:id/attempts.
type ReplaysHandler struct {
	store        ReplayStore
	forwarder    ReplayForwarder
	cipher       *crypto.Cipher
	maxBodyBytes int64
	now          func() time.Time
}

// NewReplaysHandler creates a ReplaysHandler.
func NewReplaysHandler(store ReplayStore, forwarder ReplayForwarder, cipher *crypto.Cipher, maxBodyBytes int64) *ReplaysHandler {
	if maxBodyBytes <= 0 {
		maxBodyBytes = tunnel.DefaultMaxBodyBytes
	}
	return &ReplaysHandler{
		store:        store,
		forwarder:    forwarder,
		cipher:       cipher,
		maxBodyBytes: maxBodyBytes,
		now:          time.Now,
	}
}

// WithClock overrides the clock used for Stripe timestamp re-signing (for deterministic tests).
func (h *ReplaysHandler) WithClock(fn func() time.Time) *ReplaysHandler {
	if fn != nil {
		h.now = fn
	}
	return h
}

type replayRequest struct {
	EditedBody       *string             `json:"edited_body"`
	EditedBodyB64    *string             `json:"edited_body_b64"`
	EditedHeaders    map[string][]string `json:"edited_headers"`
	ResignWithSecret bool                `json:"resign_with_secret"`
}

// Replay handles POST /api/v1/events/:id/replay.
// Original replays use trigger_type='manual_replay'; edited or re-signed replays use 'edited_replay'.
// Per SPEC.md, replays append a new delivery_attempts row without mutating events.delivery_state.
func (h *ReplaysHandler) Replay(c *gin.Context) {
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	ctx := c.Request.Context()
	ev, ep, err := h.store.GetEventByID(ctx, c.Param("id"))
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
		c.JSON(http.StatusBadRequest, gin.H{"error": "replay is not supported for sandbox endpoints"})
		return
	}
	if ep.UserID == nil || *ep.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "event not found"})
		return
	}

	var req replayRequest
	if c.Request.Body != nil {
		maxEnvelope := h.maxBodyBytes*2 + 65536
		limited := io.LimitReader(c.Request.Body, maxEnvelope+1)
		rawReqBody, readErr := io.ReadAll(limited)
		if readErr != nil {
			if isMaxBytesError(readErr) {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "replay request body too large"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
			return
		}
		if int64(len(rawReqBody)) > maxEnvelope {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{
				"error":     "replay request body too large",
				"max_bytes": maxEnvelope,
			})
			return
		}
		if len(strings.TrimSpace(string(rawReqBody))) > 0 {
			if err := json.Unmarshal(rawReqBody, &req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request body"})
				return
			}
		}
	}

	if req.EditedBody != nil && req.EditedBodyB64 != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot specify both edited_body and edited_body_b64"})
		return
	}

	rawBody := append([]byte(nil), ev.RawBody...)
	if req.EditedBodyB64 != nil {
		decoded, decErr := base64.StdEncoding.DecodeString(*req.EditedBodyB64)
		if decErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "edited_body_b64 is not valid base64"})
			return
		}
		rawBody = decoded
	} else if req.EditedBody != nil {
		rawBody = []byte(*req.EditedBody)
	}

	if int64(len(rawBody)) > h.maxBodyBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{
			"error":     "edited payload exceeds max body size",
			"max_bytes": h.maxBodyBytes,
		})
		return
	}

	srcHeaders := ev.Headers
	if req.EditedHeaders != nil {
		srcHeaders = req.EditedHeaders
	}
	// Strip RFC 9110 hop-by-hop headers AND any stale Content-Length header.
	headers := stripReplayHeaders(srcHeaders)

	isEdited := req.EditedBody != nil || req.EditedBodyB64 != nil || req.EditedHeaders != nil || req.ResignWithSecret
	triggerType := "manual_replay"
	if isEdited {
		triggerType = "edited_replay"
	}

	if req.ResignWithSecret {
		if ep.HMACProvider == "" || ep.HMACProvider == htmac.ProviderNone || len(ep.EncryptedHMACSecret) == 0 || h.cipher == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "endpoint has no HMAC provider or secret configured for re-signing"})
			return
		}
		secret, decErr := h.cipher.Decrypt(ep.EncryptedHMACSecret)
		if decErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to decrypt endpoint HMAC secret"})
			return
		}
		headerName := ""
		if ep.HMACHeaderName != nil {
			headerName = *ep.HMACHeaderName
		}
		signedHeaders, _, _, signErr := htmac.Sign(ep.HMACProvider, headerName, secret, headers, rawBody, h.now())
		clear(secret)
		if signErr != nil {
			if errors.Is(signErr, htmac.ErrMissingHeaderName) {
				c.JSON(http.StatusBadRequest, gin.H{"error": "generic HMAC provider requires hmac_header_name"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": signErr.Error()})
			return
		}
		headers = signedHeaders
	}

	if h.forwarder == nil || !h.forwarder.IsOnline(ctx, ep.ID) {
		c.JSON(http.StatusConflict, gin.H{
			"error":   "TUNNEL_OFFLINE",
			"message": "no active CLI tunnel connected for this endpoint",
		})
		return
	}

	reqFrame := tunnel.RequestFrame{
		Type:        tunnel.FrameTypeHTTPRequest,
		EventID:     ev.ID,
		TriggerType: triggerType,
		Method:      ev.Method,
		Subpath:     ev.Subpath,
		QueryString: ev.QueryString,
		Headers:     headers,
		BodyB64:     base64.StdEncoding.EncodeToString(rawBody),
	}

	res, fwdErr := h.forwarder.Forward(ctx, ep.ID, reqFrame)
	if fwdErr != nil {
		payload := gin.H{"error": fwdErr.Error()}
		if res != nil && res.Attempt != nil {
			payload["attempt"] = toAttemptDTO(res.Attempt)
		}
		switch {
		case errors.Is(fwdErr, tunnel.ErrTunnelOffline):
			c.JSON(http.StatusConflict, gin.H{
				"error":   "TUNNEL_OFFLINE",
				"message": "no active CLI tunnel connected for this endpoint",
			})
		case errors.Is(fwdErr, tunnel.ErrTunnelSaturated):
			c.Header("Retry-After", "1")
			c.JSON(http.StatusServiceUnavailable, payload)
		case errors.Is(fwdErr, tunnel.ErrForwardTimeout):
			c.JSON(http.StatusGatewayTimeout, payload)
		default:
			c.JSON(http.StatusBadGateway, payload)
		}
		return
	}

	var attemptDTO *AttemptResponse
	if res.Attempt != nil {
		dto := toAttemptDTO(res.Attempt)
		attemptDTO = &dto
	} else {
		code := res.StatusCode
		dto := toAttemptDTO(&db.DeliveryAttempt{
			EventID:            ev.ID,
			EndpointID:         ep.ID,
			TriggerType:        triggerType,
			Status:             res.AttemptStatus,
			ResponseStatusCode: &code,
			ResponseHeaders:    res.Headers,
			ResponseBody:       res.Body,
			DurationMS:         res.DurationMS,
			AttemptedAt:        time.Now().UTC(),
		})
		attemptDTO = &dto
	}

	c.JSON(http.StatusOK, gin.H{"attempt": attemptDTO})
}

// ListAttempts handles GET /api/v1/events/:id/attempts (ordered newest-first).
func (h *ReplaysHandler) ListAttempts(c *gin.Context) {
	ctx := c.Request.Context()
	ev, ep, err := h.store.GetEventByID(ctx, c.Param("id"))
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

	if !authorizeEndpointAccess(c, ep) {
		return
	}

	attempts, err := h.store.ListDeliveryAttemptsByEvent(ctx, ev.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list delivery attempts"})
		return
	}

	dtos := make([]AttemptResponse, 0, len(attempts))
	for _, a := range attempts {
		dtos = append(dtos, toAttemptDTO(a))
	}
	c.JSON(http.StatusOK, gin.H{"attempts": dtos})
}

func toAttemptDTO(a *db.DeliveryAttempt) AttemptResponse {
	isText := utf8.Valid(a.ResponseBody) && bytes.IndexByte(a.ResponseBody, 0) < 0
	bodyText := ""
	if isText && len(a.ResponseBody) > 0 {
		bodyText = string(a.ResponseBody)
	}
	return AttemptResponse{
		ID:                 a.ID,
		EventID:            a.EventID,
		EndpointID:         a.EndpointID,
		TriggerType:        a.TriggerType,
		Status:             a.Status,
		ResponseStatusCode: a.ResponseStatusCode,
		ResponseHeaders:    a.ResponseHeaders,
		ResponseBody:       bodyText,
		ResponseBodyB64:    base64.StdEncoding.EncodeToString(a.ResponseBody),
		IsBinary:           !isText,
		DurationMS:         a.DurationMS,
		ErrorMessage:       a.ErrorMessage,
		AttemptedAt:        a.AttemptedAt,
	}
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
