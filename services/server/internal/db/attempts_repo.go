package db

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// DeliveryAttempt represents a row in the delivery_attempts table.
type DeliveryAttempt struct {
	ID                 string              `json:"id"`
	EventID            string              `json:"event_id"`
	EndpointID         string              `json:"endpoint_id"`
	TriggerType        string              `json:"trigger_type"`
	Status             string              `json:"status"`
	ResponseStatusCode *int                `json:"response_status_code,omitempty"`
	ResponseHeaders    map[string][]string `json:"response_headers,omitempty"`
	ResponseBody       []byte              `json:"-"`
	DurationMS         int                 `json:"duration_ms"`
	ErrorMessage       *string             `json:"error_message,omitempty"`
	AttemptedAt        time.Time           `json:"attempted_at"`
}

// InsertDeliveryAttempt records a webhook delivery attempt in PostgreSQL.
func (r *Repository) InsertDeliveryAttempt(ctx context.Context, a *DeliveryAttempt) error {
	var headersJSON []byte
	if a.ResponseHeaders != nil {
		var err error
		headersJSON, err = json.Marshal(a.ResponseHeaders)
		if err != nil {
			return fmt.Errorf("db: marshal response headers: %w", err)
		}
	}

	const q = `
		INSERT INTO delivery_attempts (
			event_id, endpoint_id, trigger_type, status,
			response_status_code, response_headers, response_body,
			duration_ms, error_message
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, attempted_at
	`
	err := r.pool.QueryRow(
		ctx, q,
		a.EventID, a.EndpointID, a.TriggerType, a.Status,
		a.ResponseStatusCode, headersJSON, a.ResponseBody,
		a.DurationMS, a.ErrorMessage,
	).Scan(&a.ID, &a.AttemptedAt)
	if err != nil {
		return fmt.Errorf("db: insert delivery attempt: %w", err)
	}
	return nil
}

// UpdateEventDeliveryState updates the delivery_state column of an event.
func (r *Repository) UpdateEventDeliveryState(ctx context.Context, eventID, state string) error {
	_, err := r.pool.Exec(ctx, `UPDATE events SET delivery_state = $1 WHERE id = $2`, state, eventID)
	if err != nil {
		return fmt.Errorf("db: update event delivery state: %w", err)
	}
	return nil
}
