package sse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/db"
)

const keepaliveInterval = 15 * time.Second

// ChannelForEndpoint returns the Redis Pub/Sub channel name for an endpoint's SSE stream.
func ChannelForEndpoint(endpointID string) string {
	return "sse:endpoint:" + endpointID
}

// EndpointLookup resolves an endpoint by ID.
type EndpointLookup interface {
	GetEndpointByID(ctx context.Context, id string) (*db.Endpoint, error)
}

// StreamHandler streams live webhook events over Server-Sent Events from Redis Pub/Sub.
type StreamHandler struct {
	endpoints    EndpointLookup
	redis        *redis.Client
	shutdownCh   chan struct{}
	shutdownOnce sync.Once
}

// NewStreamHandler creates an SSE StreamHandler.
func NewStreamHandler(endpoints EndpointLookup, rdb *redis.Client) *StreamHandler {
	return &StreamHandler{
		endpoints:  endpoints,
		redis:      rdb,
		shutdownCh: make(chan struct{}),
	}
}

// Shutdown signals all active SSE streams to close promptly so http.Server.Shutdown
// does not stall waiting on long-lived EventSource connections.
func (h *StreamHandler) Shutdown() {
	if h == nil {
		return
	}
	h.shutdownOnce.Do(func() {
		close(h.shutdownCh)
	})
}

// PublishEvent serializes summary and publishes it to the endpoint's Redis Pub/Sub channel.
func PublishEvent(ctx context.Context, rdb *redis.Client, endpointID string, summary db.EventSummary) error {
	payload, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("sse: marshal event summary: %w", err)
	}
	if err := rdb.Publish(ctx, ChannelForEndpoint(endpointID), payload).Err(); err != nil {
		return fmt.Errorf("sse: redis publish: %w", err)
	}
	return nil
}

// Stream handles GET /api/v1/endpoints/:id/stream.
func (h *StreamHandler) Stream(c *gin.Context) {
	select {
	case <-h.shutdownCh:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "server shutting down"})
		return
	default:
	}

	endpointID := c.Param("id")
	ep, err := h.endpoints.GetEndpointByID(c.Request.Context(), endpointID)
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
	if !ep.IsSandbox {
		user, ok := auth.UserFromContext(c)
		if !ok {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
			return
		}
		if ep.UserID == nil || *ep.UserID != user.ID {
			c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
			return
		}
	}

	ctx := c.Request.Context()
	// Always subscribe to the canonical lowercase ep.ID returned by PostgreSQL.
	pubsub := h.redis.Subscribe(ctx, ChannelForEndpoint(ep.ID))
	defer pubsub.Close()

	// Wait for subscription confirmation before streaming so immediate events are not missed.
	if _, err := pubsub.Receive(ctx); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to subscribe to event stream"})
		return
	}

	w := c.Writer
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, ok := w.(http.Flusher)
	if !ok {
		return
	}

	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	msgCh := pubsub.Channel()
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-h.shutdownCh:
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case msg, open := <-msgCh:
			if !open {
				return
			}
			if _, err := fmt.Fprintf(w, "event: webhook\ndata: %s\n\n", msg.Payload); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
