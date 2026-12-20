package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/db"
)

// EventStore defines persistence operations required by EventsHandler.
type EventStore interface {
	GetEndpointByID(ctx context.Context, id string) (*db.Endpoint, error)
	ListEvents(ctx context.Context, f db.EventFilter) ([]db.EventSummary, int, error)
	GetEventByID(ctx context.Context, id string) (*db.Event, *db.Endpoint, error)
}

// EventsHandler serves captured event listing and detail endpoints.
type EventsHandler struct {
	repo EventStore
}

// NewEventsHandler creates an EventsHandler.
func NewEventsHandler(repo EventStore) *EventsHandler {
	return &EventsHandler{repo: repo}
}

// ListByEndpoint handles GET /api/v1/endpoints/:id/events.
func (h *EventsHandler) ListByEndpoint(c *gin.Context) {
	ctx := c.Request.Context()
	endpointID := c.Param("id")

	ep, err := h.repo.GetEndpointByID(ctx, endpointID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
		if errors.Is(err, db.ErrInvalidID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid endpoint id"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load endpoint"})
		return
	}

	if !authorizeEndpointAccess(c, ep) {
		return
	}

	limit := parseIntQuery(c, "limit", 50)
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	offset := parseIntQuery(c, "offset", 0)
	if offset < 0 {
		offset = 0
	}

	var hmacVerified *bool
	if rawHMAC := strings.TrimSpace(c.Query("hmac_verified")); rawHMAC != "" {
		switch strings.ToLower(rawHMAC) {
		case "true":
			v := true
			hmacVerified = &v
		case "false":
			v := false
			hmacVerified = &v
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "hmac_verified must be 'true' or 'false'"})
			return
		}
	}

	events, total, err := h.repo.ListEvents(ctx, db.EventFilter{
		EndpointID:    ep.ID,
		Method:        strings.TrimSpace(c.Query("method")),
		DeliveryState: strings.TrimSpace(c.Query("delivery_state")),
		HMACVerified:  hmacVerified,
		Query:         strings.TrimSpace(c.Query("q")),
		Limit:         limit,
		Offset:        offset,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list events"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

// GetByID handles GET /api/v1/events/:id with masked headers for display.
func (h *EventsHandler) GetByID(c *gin.Context) {
	ctx := c.Request.Context()
	eventID := c.Param("id")

	ev, ep, err := h.repo.GetEventByID(ctx, eventID)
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

	// Sandbox endpoints permanently mask sensitive headers and never permit ?unmask=true.
	unmask := !ep.IsSandbox && strings.EqualFold(strings.TrimSpace(c.Query("unmask")), "true")
	if unmask {
		c.Header("Cache-Control", "no-store")
	}

	maskedNames := ep.MaskedHeaders
	if ep.IsSandbox && len(maskedNames) == 0 {
		maskedNames = []string{"authorization", "cookie", "x-api-key"}
	}
	maskedSet := make(map[string]struct{}, len(maskedNames))
	for _, hName := range maskedNames {
		maskedSet[strings.ToLower(strings.TrimSpace(hName))] = struct{}{}
	}

	displayHeaders := make(map[string][]string, len(ev.Headers))
	maskedApplied := make([]string, 0)
	for k, vals := range ev.Headers {
		if _, shouldMask := maskedSet[strings.ToLower(k)]; shouldMask {
			maskedApplied = append(maskedApplied, k)
			if !unmask {
				displayHeaders[k] = []string{"[MASKED]"}
				continue
			}
		}
		copied := make([]string, len(vals))
		copy(copied, vals)
		displayHeaders[k] = copied
	}

	// Treat payloads containing NUL bytes (\x00) as binary even though Go's utf8.Valid accepts 0x00.
	isText := utf8.Valid(ev.RawBody) && bytes.IndexByte(ev.RawBody, 0) < 0
	bodyText := ""
	if isText {
		bodyText = string(ev.RawBody)
	}

	c.JSON(http.StatusOK, gin.H{
		"id":              ev.ID,
		"endpoint_id":     ev.EndpointID,
		"method":          ev.Method,
		"subpath":         ev.Subpath,
		"query_string":    ev.QueryString,
		"headers":         displayHeaders,
		"masked_headers":  maskedApplied,
		"body":            bodyText,
		"body_b64":        base64.StdEncoding.EncodeToString(ev.RawBody),
		"is_binary":       !isText,
		"body_size_bytes": ev.BodySizeBytes,
		"content_type":    ev.ContentType,
		"source_ip":       ev.SourceIP,
		"hmac_verified":   ev.HMACVerified,
		"is_redacted":     ev.IsRedacted,
		"delivery_state":  ev.DeliveryState,
		"received_at":     ev.ReceivedAt,
		"expires_at":      ev.ExpiresAt,
	})
}

func authorizeEndpointAccess(c *gin.Context, ep *db.Endpoint) bool {
	if ep.IsSandbox {
		return true
	}
	user, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return false
	}
	if ep.UserID == nil || *ep.UserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
		return false
	}
	return true
}

func parseIntQuery(c *gin.Context, key string, fallback int) int {
	raw := c.Query(key)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return n
}
