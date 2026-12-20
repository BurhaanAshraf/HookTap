package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound               = errors.New("db: record not found")
	ErrSandboxEventCapReached = errors.New("db: sandbox event cap reached")
)

// Endpoint represents a row in the endpoints table.
type Endpoint struct {
	ID                  string     `json:"id"`
	UserID              *string    `json:"user_id,omitempty"`
	Slug                string     `json:"slug"`
	Name                string     `json:"name"`
	IsSandbox           bool       `json:"is_sandbox"`
	OfflineStatusCode   int16      `json:"offline_status_code"`
	HMACProvider        string     `json:"hmac_provider"`
	HMACHeaderName      *string    `json:"hmac_header_name,omitempty"`
	EncryptedHMACSecret []byte     `json:"-"`
	HMACEnforce         bool       `json:"hmac_enforce"`
	RedactJSONPaths     []string   `json:"redact_json_paths"`
	MaskedHeaders       []string   `json:"masked_headers"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// Event represents a captured webhook request in the events table.
type Event struct {
	ID            string              `json:"id"`
	EndpointID    string              `json:"endpoint_id"`
	Method        string              `json:"method"`
	Subpath       string              `json:"subpath"`
	QueryString   string              `json:"query_string"`
	Headers       map[string][]string `json:"headers"`
	RawBody       []byte              `json:"-"`
	BodySizeBytes int                 `json:"body_size_bytes"`
	ContentType   string              `json:"content_type"`
	SourceIP      string              `json:"source_ip"`
	HMACVerified  *bool               `json:"hmac_verified"`
	IsRedacted    bool                `json:"is_redacted"`
	DeliveryState string              `json:"delivery_state"`
	ReceivedAt    time.Time           `json:"received_at"`
	ExpiresAt     time.Time           `json:"expires_at"`
}

// EventSummary is the lightweight representation used for lists and SSE Pub/Sub.
type EventSummary struct {
	ID            string    `json:"id"`
	EndpointID    string    `json:"endpoint_id"`
	Method        string    `json:"method"`
	Subpath       string    `json:"subpath"`
	QueryString   string    `json:"query_string"`
	BodySizeBytes int       `json:"body_size_bytes"`
	ContentType   string    `json:"content_type"`
	SourceIP      string    `json:"source_ip"`
	HMACVerified  *bool     `json:"hmac_verified"`
	IsRedacted    bool      `json:"is_redacted"`
	DeliveryState string    `json:"delivery_state"`
	ReceivedAt    time.Time `json:"received_at"`
}

// EventFilter specifies query filters and pagination for listing events.
type EventFilter struct {
	EndpointID    string
	Method        string
	DeliveryState string
	HMACVerified  *bool
	Query         string
	Limit         int
	Offset        int
}

// Repository provides PostgreSQL data access methods.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// CreateSandboxEndpoint inserts an anonymous Quick Capture sandbox endpoint with a 24h TTL.
func (r *Repository) CreateSandboxEndpoint(ctx context.Context, slug, name string, expiresAt time.Time) (*Endpoint, error) {
	const q = `
		INSERT INTO endpoints (slug, name, is_sandbox, expires_at)
		VALUES ($1, $2, true, $3)
		RETURNING id, user_id, slug, name, is_sandbox, offline_status_code,
		          hmac_provider, hmac_header_name, encrypted_hmac_secret, hmac_enforce,
		          redact_json_paths, masked_headers, expires_at, created_at, updated_at
	`
	row := r.pool.QueryRow(ctx, q, slug, name, expiresAt)
	return scanEndpoint(row)
}

// GetEndpointBySlug retrieves an active (non-expired) endpoint by slug.
func (r *Repository) GetEndpointBySlug(ctx context.Context, slug string) (*Endpoint, error) {
	const q = `
		SELECT id, user_id, slug, name, is_sandbox, offline_status_code,
		       hmac_provider, hmac_header_name, encrypted_hmac_secret, hmac_enforce,
		       redact_json_paths, masked_headers, expires_at, created_at, updated_at
		FROM endpoints
		WHERE slug = $1
		  AND (expires_at IS NULL OR expires_at > now())
	`
	ep, err := scanEndpoint(r.pool.QueryRow(ctx, q, slug))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return ep, err
}

// GetEndpointByID retrieves an active (non-expired) endpoint by UUID.
func (r *Repository) GetEndpointByID(ctx context.Context, id string) (*Endpoint, error) {
	const q = `
		SELECT id, user_id, slug, name, is_sandbox, offline_status_code,
		       hmac_provider, hmac_header_name, encrypted_hmac_secret, hmac_enforce,
		       redact_json_paths, masked_headers, expires_at, created_at, updated_at
		FROM endpoints
		WHERE id = $1
		  AND (expires_at IS NULL OR expires_at > now())
	`
	ep, err := scanEndpoint(r.pool.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if isInvalidUUIDError(err) {
		return nil, ErrInvalidID
	}
	return ep, err
}

// CountEventsByEndpoint returns the total number of stored events for an endpoint.
func (r *Repository) CountEventsByEndpoint(ctx context.Context, endpointID string) (int, error) {
	var count int
	err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM events WHERE endpoint_id = $1`, endpointID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("db: count events: %w", err)
	}
	return count, nil
}

// InsertEvent persists a captured webhook event with exact raw_body bytes.
func (r *Repository) InsertEvent(ctx context.Context, ev *Event) error {
	headersBytes, err := json.Marshal(ev.Headers)
	if err != nil {
		return fmt.Errorf("db: marshal headers: %w", err)
	}
	rawBody := ev.RawBody
	if rawBody == nil {
		rawBody = []byte{}
	}

	const q = `
		INSERT INTO events (
			endpoint_id, method, subpath, query_string, headers_json,
			raw_body, body_size_bytes, content_type, source_ip,
			hmac_verified, is_redacted, delivery_state, expires_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING id, received_at
	`
	err = r.pool.QueryRow(
		ctx, q,
		ev.EndpointID, ev.Method, ev.Subpath, ev.QueryString, headersBytes,
		rawBody, ev.BodySizeBytes, ev.ContentType, ev.SourceIP,
		ev.HMACVerified, ev.IsRedacted, ev.DeliveryState, ev.ExpiresAt,
	).Scan(&ev.ID, &ev.ReceivedAt)
	if err != nil {
		return fmt.Errorf("db: insert event: %w", err)
	}
	return nil
}

// InsertEventWithCap atomically checks that the endpoint has fewer than maxEvents stored events
// and inserts ev within a single transaction serialized per endpoint via pg_advisory_xact_lock.
// Returns ErrSandboxEventCapReached if the cap has already been reached.
func (r *Repository) InsertEventWithCap(ctx context.Context, ev *Event, maxEvents int) error {
	headersBytes, err := json.Marshal(ev.Headers)
	if err != nil {
		return fmt.Errorf("db: marshal headers: %w", err)
	}
	rawBody := ev.RawBody
	if rawBody == nil {
		rawBody = []byte{}
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("db: begin capped event tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Advisory transaction lock serialized by endpoint_id::text prevents READ COMMITTED
	// concurrent transactions from both observing COUNT(*) < maxEvents and overshooting the cap.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, ev.EndpointID); err != nil {
		return fmt.Errorf("db: lock sandbox cap: %w", err)
	}

	var count int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM events WHERE endpoint_id = $1`, ev.EndpointID).Scan(&count); err != nil {
		return fmt.Errorf("db: count capped events: %w", err)
	}
	if count >= maxEvents {
		return ErrSandboxEventCapReached
	}

	const q = `
		INSERT INTO events (
			endpoint_id, method, subpath, query_string, headers_json,
			raw_body, body_size_bytes, content_type, source_ip,
			hmac_verified, is_redacted, delivery_state, expires_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING id, received_at
	`
	if err := tx.QueryRow(
		ctx, q,
		ev.EndpointID, ev.Method, ev.Subpath, ev.QueryString, headersBytes,
		rawBody, ev.BodySizeBytes, ev.ContentType, ev.SourceIP,
		ev.HMACVerified, ev.IsRedacted, ev.DeliveryState, ev.ExpiresAt,
	).Scan(&ev.ID, &ev.ReceivedAt); err != nil {
		return fmt.Errorf("db: insert capped event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("db: commit capped event tx: %w", err)
	}
	return nil
}

// ListEvents returns paginated, filtered event summaries ordered newest-first.
func (r *Repository) ListEvents(ctx context.Context, f EventFilter) ([]EventSummary, int, error) {
	if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}

	where := []string{"endpoint_id = $1"}
	args := []any{f.EndpointID}
	argIdx := 2

	if f.Method != "" {
		where = append(where, fmt.Sprintf("UPPER(method) = UPPER($%d)", argIdx))
		args = append(args, f.Method)
		argIdx++
	}
	if f.DeliveryState != "" {
		where = append(where, fmt.Sprintf("delivery_state = $%d", argIdx))
		args = append(args, f.DeliveryState)
		argIdx++
	}
	if f.HMACVerified != nil {
		where = append(where, fmt.Sprintf("hmac_verified = $%d", argIdx))
		args = append(args, *f.HMACVerified)
		argIdx++
	}
	if f.Query != "" {
		pattern := "%" + f.Query + "%"
		// Fast path: when raw_body contains no NUL byte (0x00), convert directly via LATIN1.
		// Fallback: filter out '00' byte pairs on the hex encoding so Postgres UTF-8 TEXT never
		// crashes with SQLSTATE 22021 (invalid byte sequence 0x00) on binary/gzipped payloads.
		where = append(where, fmt.Sprintf(
			`(subpath ILIKE $%d OR query_string ILIKE $%d OR content_type ILIKE $%d OR (octet_length(raw_body) <= 65536 AND (CASE WHEN position(decode('00', 'hex') IN raw_body) = 0 THEN convert_from(raw_body, 'LATIN1') ELSE convert_from(decode((SELECT coalesce(string_agg(m[1], ''), '') FROM regexp_matches(encode(raw_body, 'hex'), '..', 'g') AS m WHERE m[1] <> '00'), 'hex'), 'LATIN1') END) ILIKE $%d))`,
			argIdx, argIdx, argIdx, argIdx,
		))
		args = append(args, pattern)
		argIdx++
	}

	whereClause := strings.Join(where, " AND ")

	var total int
	countSQL := "SELECT COUNT(*) FROM events WHERE " + whereClause
	if err := r.pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("db: count filtered events: %w", err)
	}

	listSQL := fmt.Sprintf(`
		SELECT id, endpoint_id, method, subpath, query_string,
		       body_size_bytes, content_type, source_ip,
		       hmac_verified, is_redacted, delivery_state, received_at
		FROM events
		WHERE %s
		ORDER BY received_at DESC
		LIMIT $%d OFFSET $%d
	`, whereClause, argIdx, argIdx+1)
	args = append(args, f.Limit, f.Offset)

	rows, err := r.pool.Query(ctx, listSQL, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("db: list events: %w", err)
	}
	defer rows.Close()

	events := make([]EventSummary, 0)
	for rows.Next() {
		var s EventSummary
		if err := rows.Scan(
			&s.ID, &s.EndpointID, &s.Method, &s.Subpath, &s.QueryString,
			&s.BodySizeBytes, &s.ContentType, &s.SourceIP,
			&s.HMACVerified, &s.IsRedacted, &s.DeliveryState, &s.ReceivedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("db: scan event summary: %w", err)
		}
		events = append(events, s)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("db: iterate events: %w", err)
	}

	return events, total, nil
}

// GetEventByID retrieves a single event along with its parent endpoint.
func (r *Repository) GetEventByID(ctx context.Context, id string) (*Event, *Endpoint, error) {
	const q = `
		SELECT e.id, e.endpoint_id, e.method, e.subpath, e.query_string, e.headers_json,
		       e.raw_body, e.body_size_bytes, e.content_type, e.source_ip,
		       e.hmac_verified, e.is_redacted, e.delivery_state, e.received_at, e.expires_at,
		       ep.id, ep.user_id, ep.slug, ep.name, ep.is_sandbox, ep.offline_status_code,
		       ep.hmac_provider, ep.hmac_header_name, ep.encrypted_hmac_secret, ep.hmac_enforce,
		       ep.redact_json_paths, ep.masked_headers, ep.expires_at, ep.created_at, ep.updated_at
		FROM events e
		JOIN endpoints ep ON ep.id = e.endpoint_id
		WHERE e.id = $1
		  AND e.expires_at > now()
		  AND (ep.expires_at IS NULL OR ep.expires_at > now())
	`
	var (
		ev          Event
		ep          Endpoint
		headersJSON []byte
		redactJSON  []byte
		maskedJSON  []byte
	)
	err := r.pool.QueryRow(ctx, q, id).Scan(
		&ev.ID, &ev.EndpointID, &ev.Method, &ev.Subpath, &ev.QueryString, &headersJSON,
		&ev.RawBody, &ev.BodySizeBytes, &ev.ContentType, &ev.SourceIP,
		&ev.HMACVerified, &ev.IsRedacted, &ev.DeliveryState, &ev.ReceivedAt, &ev.ExpiresAt,
		&ep.ID, &ep.UserID, &ep.Slug, &ep.Name, &ep.IsSandbox, &ep.OfflineStatusCode,
		&ep.HMACProvider, &ep.HMACHeaderName, &ep.EncryptedHMACSecret, &ep.HMACEnforce,
		&redactJSON, &maskedJSON, &ep.ExpiresAt, &ep.CreatedAt, &ep.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if isInvalidUUIDError(err) {
		return nil, nil, ErrInvalidID
	}
	if err != nil {
		return nil, nil, fmt.Errorf("db: get event: %w", err)
	}
	if err := json.Unmarshal(headersJSON, &ev.Headers); err != nil {
		return nil, nil, fmt.Errorf("db: unmarshal event headers: %w", err)
	}
	if err := json.Unmarshal(redactJSON, &ep.RedactJSONPaths); err != nil {
		return nil, nil, fmt.Errorf("db: unmarshal redact_json_paths: %w", err)
	}
	if err := json.Unmarshal(maskedJSON, &ep.MaskedHeaders); err != nil {
		return nil, nil, fmt.Errorf("db: unmarshal masked_headers: %w", err)
	}
	return &ev, &ep, nil
}

func scanEndpoint(row pgx.Row) (*Endpoint, error) {
	var (
		ep         Endpoint
		redactJSON []byte
		maskedJSON []byte
	)
	err := row.Scan(
		&ep.ID, &ep.UserID, &ep.Slug, &ep.Name, &ep.IsSandbox, &ep.OfflineStatusCode,
		&ep.HMACProvider, &ep.HMACHeaderName, &ep.EncryptedHMACSecret, &ep.HMACEnforce,
		&redactJSON, &maskedJSON, &ep.ExpiresAt, &ep.CreatedAt, &ep.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(redactJSON, &ep.RedactJSONPaths); err != nil {
		return nil, fmt.Errorf("db: unmarshal redact_json_paths: %w", err)
	}
	if err := json.Unmarshal(maskedJSON, &ep.MaskedHeaders); err != nil {
		return nil, fmt.Errorf("db: unmarshal masked_headers: %w", err)
	}
	return &ep, nil
}

func isInvalidUUIDError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "22P02"
}
