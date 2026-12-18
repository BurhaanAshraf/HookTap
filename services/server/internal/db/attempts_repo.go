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

// ListDeliveryAttemptsByEvent returns all delivery attempts for eventID ordered newest-first.
func (r *Repository) ListDeliveryAttemptsByEvent(ctx context.Context, eventID string) ([]*DeliveryAttempt, error) {
	const q = `
		SELECT id, event_id, endpoint_id, trigger_type, status,
		       response_status_code, response_headers, response_body,
		       duration_ms, error_message, attempted_at
		FROM delivery_attempts
		WHERE event_id = $1
		ORDER BY attempted_at DESC, id DESC
	`
	rows, err := r.pool.Query(ctx, q, eventID)
	if err != nil {
		if isInvalidUUIDError(err) {
			return nil, ErrInvalidID
		}
		return nil, fmt.Errorf("db: list delivery attempts: %w", err)
	}
	defer rows.Close()

	attempts := make([]*DeliveryAttempt, 0)
	for rows.Next() {
		var (
			a           DeliveryAttempt
			headersJSON []byte
		)
		if err := rows.Scan(
			&a.ID, &a.EventID, &a.EndpointID, &a.TriggerType, &a.Status,
			&a.ResponseStatusCode, &headersJSON, &a.ResponseBody,
			&a.DurationMS, &a.ErrorMessage, &a.AttemptedAt,
		); err != nil {
			return nil, fmt.Errorf("db: scan delivery attempt: %w", err)
		}
		if len(headersJSON) > 0 {
			if err := json.Unmarshal(headersJSON, &a.ResponseHeaders); err != nil {
				return nil, fmt.Errorf("db: unmarshal attempt response headers: %w", err)
			}
		}
		attempts = append(attempts, &a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: iterate delivery attempts: %w", err)
	}
	return attempts, nil
}
