package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrDeviceCodeInvalidOrExpired = errors.New("db: device code invalid, expired, or already processed")
	ErrDeviceCodePending          = errors.New("db: device code authorization pending")
	ErrDeviceCodeExpired          = errors.New("db: device code expired")
	ErrDeviceCodeConsumed         = errors.New("db: device code already consumed")
	ErrDeviceCodeDenied           = errors.New("db: device code denied")
)

// User represents a GitHub-authenticated HookTap user.
type User struct {
	ID           string    `json:"id"`
	GitHubID     int64     `json:"github_id"`
	GitHubHandle string    `json:"github_handle"`
	AvatarURL    string    `json:"avatar_url"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// DeviceCode represents a row in device_codes.
type DeviceCode struct {
	DeviceCodeHash []byte
	UserCode       string
	Status         string
	UserID         *string
	IssuedTokenEnc []byte
	ExpiresAt      time.Time
	CreatedAt      time.Time
}

// UpsertUserByGitHub creates or updates a user by their GitHub ID.
func (r *Repository) UpsertUserByGitHub(ctx context.Context, githubID int64, handle, avatarURL string) (*User, error) {
	const q = `
		INSERT INTO users (github_id, github_handle, avatar_url)
		VALUES ($1, $2, $3)
		ON CONFLICT (github_id) DO UPDATE
		SET github_handle = EXCLUDED.github_handle,
		    avatar_url = EXCLUDED.avatar_url,
		    updated_at = now()
		RETURNING id, github_id, github_handle, COALESCE(avatar_url, ''), created_at, updated_at
	`
	var u User
	if err := r.pool.QueryRow(ctx, q, githubID, handle, avatarURL).Scan(
		&u.ID, &u.GitHubID, &u.GitHubHandle, &u.AvatarURL, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("db: upsert user: %w", err)
	}
	return &u, nil
}

// GetUserByID fetches a user by UUID.
func (r *Repository) GetUserByID(ctx context.Context, userID string) (*User, error) {
	const q = `
		SELECT id, github_id, github_handle, COALESCE(avatar_url, ''), created_at, updated_at
		FROM users
		WHERE id = $1
	`
	var u User
	err := r.pool.QueryRow(ctx, q, userID).Scan(
		&u.ID, &u.GitHubID, &u.GitHubHandle, &u.AvatarURL, &u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("db: get user by id: %w", err)
	}
	return &u, nil
}

// CreateSession stores a new SHA-256 hashed browser session.
func (r *Repository) CreateSession(ctx context.Context, tokenHash []byte, userID string, expiresAt time.Time) error {
	const q = `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)`
	if _, err := r.pool.Exec(ctx, q, tokenHash, userID, expiresAt); err != nil {
		return fmt.Errorf("db: create session: %w", err)
	}
	return nil
}

// GetUserBySessionHash resolves an unexpired browser session token hash to its user.
func (r *Repository) GetUserBySessionHash(ctx context.Context, tokenHash []byte) (*User, error) {
	const q = `
		SELECT u.id, u.github_id, u.github_handle, COALESCE(u.avatar_url, ''), u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1
		  AND s.expires_at > now()
	`
	var u User
	err := r.pool.QueryRow(ctx, q, tokenHash).Scan(
		&u.ID, &u.GitHubID, &u.GitHubHandle, &u.AvatarURL, &u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("db: get user by session hash: %w", err)
	}
	return &u, nil
}

// DeleteSessionByHash deletes a browser session by its SHA-256 token hash.
func (r *Repository) DeleteSessionByHash(ctx context.Context, tokenHash []byte) error {
	if _, err := r.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash); err != nil {
		return fmt.Errorf("db: delete session: %w", err)
	}
	return nil
}

// GetUserByCLITokenHash resolves an active (unrevoked) CLI PAT hash to its user and updates last_used_at.
func (r *Repository) GetUserByCLITokenHash(ctx context.Context, tokenHash []byte) (*User, error) {
	const q = `
		UPDATE cli_tokens t
		SET last_used_at = now()
		FROM users u
		WHERE t.user_id = u.id
		  AND t.token_hash = $1
		  AND t.revoked_at IS NULL
		RETURNING u.id, u.github_id, u.github_handle, COALESCE(u.avatar_url, ''), u.created_at, u.updated_at
	`
	var u User
	err := r.pool.QueryRow(ctx, q, tokenHash).Scan(
		&u.ID, &u.GitHubID, &u.GitHubHandle, &u.AvatarURL, &u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("db: get user by cli token hash: %w", err)
	}
	return &u, nil
}

// RevokeCLITokenByHash marks a CLI token as revoked.
func (r *Repository) RevokeCLITokenByHash(ctx context.Context, tokenHash []byte) error {
	const q = `UPDATE cli_tokens SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL`
	if _, err := r.pool.Exec(ctx, q, tokenHash); err != nil {
		return fmt.Errorf("db: revoke cli token: %w", err)
	}
	return nil
}

// CreateDeviceCode inserts a pending OAuth device code row.
func (r *Repository) CreateDeviceCode(ctx context.Context, deviceCodeHash []byte, userCode string, expiresAt time.Time) error {
	normalized := strings.ToUpper(strings.TrimSpace(userCode))
	const q = `
		INSERT INTO device_codes (device_code_hash, user_code, status, expires_at)
		VALUES ($1, $2, 'pending', $3)
	`
	if _, err := r.pool.Exec(ctx, q, deviceCodeHash, normalized, expiresAt); err != nil {
		return fmt.Errorf("db: create device code: %w", err)
	}
	return nil
}

// ApproveDeviceCodeWithToken atomically approves a pending, unexpired device code and inserts the issued CLI token.
func (r *Repository) ApproveDeviceCodeWithToken(
	ctx context.Context,
	userCode string,
	userID string,
	tokenName string,
	tokenPrefix string,
	tokenHash []byte,
	issuedTokenEnc []byte,
) error {
	normalized := strings.ToUpper(strings.TrimSpace(userCode))

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("db: begin approve device tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const approveQ = `
		UPDATE device_codes
		SET status = 'approved',
		    user_id = $1,
		    issued_token_enc = $2
		WHERE user_code = $3
		  AND status = 'pending'
		  AND expires_at > now()
	`
	tag, err := tx.Exec(ctx, approveQ, userID, issuedTokenEnc, normalized)
	if err != nil {
		return fmt.Errorf("db: approve device code: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceCodeInvalidOrExpired
	}

	const insertTokenQ = `
		INSERT INTO cli_tokens (user_id, name, token_prefix, token_hash)
		VALUES ($1, $2, $3, $4)
	`
	if _, err := tx.Exec(ctx, insertTokenQ, userID, tokenName, tokenPrefix, tokenHash); err != nil {
		return fmt.Errorf("db: insert cli token: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("db: commit approve device tx: %w", err)
	}
	return nil
}

// DenyDeviceCode atomically marks a pending, unexpired device code as denied so polling returns access_denied.
func (r *Repository) DenyDeviceCode(ctx context.Context, userCode, userID string) error {
	normalized := strings.ToUpper(strings.TrimSpace(userCode))
	const q = `
		UPDATE device_codes
		SET status = 'denied',
		    user_id = $1,
		    issued_token_enc = NULL
		WHERE user_code = $2
		  AND status = 'pending'
		  AND expires_at > now()
	`
	tag, err := r.pool.Exec(ctx, q, userID, normalized)
	if err != nil {
		return fmt.Errorf("db: deny device code: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceCodeInvalidOrExpired
	}
	return nil
}

// ConsumeDeviceCode atomically consumes an approved, unexpired device code, returning the encrypted token
// and user handle while wiping issued_token_enc and marking status='consumed'.
func (r *Repository) ConsumeDeviceCode(ctx context.Context, deviceCodeHash []byte) ([]byte, string, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("db: begin consume device tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const lockQ = `
		SELECT dc.status, dc.issued_token_enc, dc.expires_at, COALESCE(u.github_handle, '')
		FROM device_codes dc
		LEFT JOIN users u ON u.id = dc.user_id
		WHERE dc.device_code_hash = $1
		FOR UPDATE OF dc
	`
	var (
		status         string
		issuedTokenEnc []byte
		expiresAt      time.Time
		githubHandle   string
	)
	err = tx.QueryRow(ctx, lockQ, deviceCodeHash).Scan(&status, &issuedTokenEnc, &expiresAt, &githubHandle)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", fmt.Errorf("db: lock device code: %w", err)
	}

	if status == "consumed" {
		return nil, "", ErrDeviceCodeConsumed
	}
	if status == "denied" {
		return nil, "", ErrDeviceCodeDenied
	}
	if time.Now().UTC().After(expiresAt) {
		return nil, "", ErrDeviceCodeExpired
	}
	if status == "pending" {
		return nil, "", ErrDeviceCodePending
	}
	if status != "approved" || len(issuedTokenEnc) == 0 {
		return nil, "", ErrDeviceCodeInvalidOrExpired
	}

	const consumeQ = `
		UPDATE device_codes
		SET status = 'consumed',
		    issued_token_enc = NULL
		WHERE device_code_hash = $1
	`
	if _, err := tx.Exec(ctx, consumeQ, deviceCodeHash); err != nil {
		return nil, "", fmt.Errorf("db: mark device code consumed: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, "", fmt.Errorf("db: commit consume device tx: %w", err)
	}

	return issuedTokenEnc, githubHandle, nil
}
