package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrInvalidID indicates a malformed UUID parameter.
var ErrInvalidID = errors.New("db: invalid uuid")

// DeleteExpiredEvents deletes all events whose expires_at timestamp is in the past.
func (r *Repository) DeleteExpiredEvents(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM events WHERE expires_at < now()`)
	if err != nil {
		return 0, fmt.Errorf("db: delete expired events: %w", err)
	}
	return tag.RowsAffected(), nil
}

// DeleteExpiredSandboxEndpoints deletes all expired Quick Capture sandbox endpoints
// (ON DELETE CASCADE removes any remaining sandbox events and attempts).
func (r *Repository) DeleteExpiredSandboxEndpoints(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM endpoints
		WHERE is_sandbox = true
		  AND expires_at IS NOT NULL
		  AND expires_at < now()
	`)
	if err != nil {
		return 0, fmt.Errorf("db: delete expired sandbox endpoints: %w", err)
	}
	return tag.RowsAffected(), nil
}

// GetEventsByIDsForEndpoint returns the subset of eventIDs that exist and belong to endpointID.
func (r *Repository) GetEventsByIDsForEndpoint(ctx context.Context, endpointID string, eventIDs []string) ([]string, error) {
	if len(eventIDs) == 0 {
		return []string{}, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id::text
		FROM events
		WHERE endpoint_id = $1
		  AND id = ANY($2::uuid[])
	`, endpointID, eventIDs)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
			return nil, ErrInvalidID
		}
		return nil, fmt.Errorf("db: get events by ids for endpoint: %w", err)
	}
	defer rows.Close()

	found := make([]string, 0, len(eventIDs))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("db: scan event id: %w", err)
		}
		found = append(found, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: iterate event ids: %w", err)
	}
	return found, nil
}
