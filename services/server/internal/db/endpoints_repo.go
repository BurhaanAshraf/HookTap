package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var ErrSlugTaken = errors.New("db: endpoint slug already taken")

// CreateEndpointParams specifies fields for creating a user-owned webhook endpoint.
type CreateEndpointParams struct {
	UserID              string
	Slug                string
	Name                string
	OfflineStatusCode   int16
	HMACProvider        string
	HMACHeaderName      *string
	EncryptedHMACSecret []byte
	HMACEnforce         bool
	RedactJSONPaths     []string
	MaskedHeaders       []string
}

// UpdateEndpointParams specifies mutable fields for updating a user-owned endpoint.
type UpdateEndpointParams struct {
	ID                  string
	UserID              string
	Name                string
	OfflineStatusCode   int16
	HMACProvider        string
	HMACHeaderName      *string
	EncryptedHMACSecret []byte
	HMACEnforce         bool
	RedactJSONPaths     []string
	MaskedHeaders       []string
}

// ListEndpointsByUser returns all non-sandbox endpoints owned by userID ordered newest-first.
func (r *Repository) ListEndpointsByUser(ctx context.Context, userID string) ([]*Endpoint, error) {
	const q = `
		SELECT id, user_id, slug, name, is_sandbox, offline_status_code,
		       hmac_provider, hmac_header_name, encrypted_hmac_secret, hmac_enforce,
		       redact_json_paths, masked_headers, expires_at, created_at, updated_at
		FROM endpoints
		WHERE user_id = $1
		  AND is_sandbox = false
		ORDER BY created_at DESC
	`
	rows, err := r.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, fmt.Errorf("db: list endpoints by user: %w", err)
	}
	defer rows.Close()

	endpoints := make([]*Endpoint, 0)
	for rows.Next() {
		ep, err := scanEndpoint(rows)
		if err != nil {
			return nil, fmt.Errorf("db: scan endpoint: %w", err)
		}
		endpoints = append(endpoints, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: iterate endpoints: %w", err)
	}
	return endpoints, nil
}

// CreateEndpoint inserts a new user-owned endpoint.
func (r *Repository) CreateEndpoint(ctx context.Context, p CreateEndpointParams) (*Endpoint, error) {
	redactJSON, err := json.Marshal(nonNilSlice(p.RedactJSONPaths))
	if err != nil {
		return nil, fmt.Errorf("db: marshal redact_json_paths: %w", err)
	}
	maskedJSON, err := json.Marshal(nonNilSlice(p.MaskedHeaders))
	if err != nil {
		return nil, fmt.Errorf("db: marshal masked_headers: %w", err)
	}

	const q = `
		INSERT INTO endpoints (
			user_id, slug, name, is_sandbox, offline_status_code,
			hmac_provider, hmac_header_name, encrypted_hmac_secret, hmac_enforce,
			redact_json_paths, masked_headers
		)
		VALUES ($1, $2, $3, false, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id, user_id, slug, name, is_sandbox, offline_status_code,
		          hmac_provider, hmac_header_name, encrypted_hmac_secret, hmac_enforce,
		          redact_json_paths, masked_headers, expires_at, created_at, updated_at
	`
	ep, err := scanEndpoint(r.pool.QueryRow(
		ctx, q,
		p.UserID, p.Slug, p.Name, p.OfflineStatusCode,
		p.HMACProvider, p.HMACHeaderName, p.EncryptedHMACSecret, p.HMACEnforce,
		redactJSON, maskedJSON,
	))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrSlugTaken
		}
		return nil, fmt.Errorf("db: create endpoint: %w", err)
	}
	return ep, nil
}

// UpdateEndpoint updates an endpoint owned by p.UserID and returns ErrNotFound if not found/owned.
func (r *Repository) UpdateEndpoint(ctx context.Context, p UpdateEndpointParams) (*Endpoint, error) {
	redactJSON, err := json.Marshal(nonNilSlice(p.RedactJSONPaths))
	if err != nil {
		return nil, fmt.Errorf("db: marshal redact_json_paths: %w", err)
	}
	maskedJSON, err := json.Marshal(nonNilSlice(p.MaskedHeaders))
	if err != nil {
		return nil, fmt.Errorf("db: marshal masked_headers: %w", err)
	}

	const q = `
		UPDATE endpoints
		SET name = $1,
		    offline_status_code = $2,
		    hmac_provider = $3,
		    hmac_header_name = $4,
		    encrypted_hmac_secret = $5,
		    hmac_enforce = $6,
		    redact_json_paths = $7,
		    masked_headers = $8,
		    updated_at = now()
		WHERE id = $9
		  AND user_id = $10
		  AND is_sandbox = false
		RETURNING id, user_id, slug, name, is_sandbox, offline_status_code,
		          hmac_provider, hmac_header_name, encrypted_hmac_secret, hmac_enforce,
		          redact_json_paths, masked_headers, expires_at, created_at, updated_at
	`
	ep, err := scanEndpoint(r.pool.QueryRow(
		ctx, q,
		p.Name, p.OfflineStatusCode, p.HMACProvider, p.HMACHeaderName,
		p.EncryptedHMACSecret, p.HMACEnforce, redactJSON, maskedJSON, p.ID, p.UserID,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if isInvalidUUIDError(err) {
		return nil, ErrInvalidID
	}
	if err != nil {
		return nil, fmt.Errorf("db: update endpoint: %w", err)
	}
	return ep, nil
}

// DeleteEndpoint deletes a user-owned endpoint and returns ErrNotFound if not found/owned.
func (r *Repository) DeleteEndpoint(ctx context.Context, id, userID string) error {
	tag, err := r.pool.Exec(
		ctx,
		`DELETE FROM endpoints WHERE id = $1 AND user_id = $2 AND is_sandbox = false`,
		id, userID,
	)
	if err != nil {
		if isInvalidUUIDError(err) {
			return ErrInvalidID
		}
		return fmt.Errorf("db: delete endpoint: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
