# Data Layer & Redis (Chunk 0)

## PostgreSQL Connection (`services/server/internal/db/db.go`)
- Driver: `github.com/jackc/pgx/v5/pgxpool`.
- `db.Connect(ctx, databaseURL) (*pgxpool.Pool, error)` — `MaxConns=25`, `MinConns=2`, `MaxConnLifetime=30m`, `MaxConnIdleTime=5m`; verifies with 5s `Ping`.

## Migration Runner (`services/server/internal/db/migrate.go`)
- `db.RunMigrations(ctx, pool, migrationsDir) error` — Runs automatically on server startup (`MIGRATIONS_DIR=/app/migrations` in Docker, `migrations` default locally).
- Creates tracking table `schema_migrations (filename TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`.
- Applies unapplied `*.sql` files in lexicographical order, each inside a single transaction.

## Schema (`migrations/0001_init.sql`)
Extension: `pgcrypto` (for `gen_random_uuid()`). All `CREATE TABLE` and `CREATE INDEX` statements use `IF NOT EXISTS`.

1. **`users`**: `id UUID PK`, `github_id BIGINT UNIQUE NOT NULL`, `github_handle TEXT NOT NULL`, `avatar_url TEXT`, `created_at`, `updated_at`.
2. **`sessions`**: `id UUID PK`, `token_hash BYTEA UNIQUE NOT NULL` (SHA-256), `user_id UUID FK → users(id) CASCADE`, `expires_at`, `created_at`.
   - Index: `idx_sessions_user (user_id)`.
3. **`cli_tokens`**: `id UUID PK`, `user_id UUID FK → users(id) CASCADE`, `name`, `token_prefix`, `token_hash BYTEA UNIQUE NOT NULL`, `last_used_at`, `revoked_at`, `created_at`.
   - Index: `idx_cli_tokens_user (user_id)`.
4. **`device_codes`**: `device_code_hash BYTEA PK`, `user_code TEXT UNIQUE NOT NULL`, `status CHECK ('pending','approved','denied','consumed')`, `user_id UUID FK → users(id) CASCADE`, `issued_token_enc BYTEA` (AES-256-GCM), `expires_at`, `created_at`.
5. **`endpoints`**: `id UUID PK`, `user_id UUID FK → users(id) CASCADE` (`NULL` for sandbox), `slug TEXT UNIQUE NOT NULL`, `name`, `is_sandbox BOOL DEFAULT false`, `offline_status_code SMALLINT DEFAULT 202 CHECK (202, 503)`, `hmac_provider CHECK ('none','github','stripe','razorpay','generic')`, `hmac_header_name`, `encrypted_hmac_secret BYTEA`, `redact_json_paths JSONB DEFAULT '[]'`, `masked_headers JSONB DEFAULT '["authorization","cookie","x-api-key"]'`, `expires_at`, `created_at`, `updated_at`.
   - Indexes: `idx_endpoints_user (user_id)`, `idx_endpoints_expires (expires_at) WHERE expires_at IS NOT NULL`.
6. **`events`**: `id UUID PK`, `endpoint_id UUID FK → endpoints(id) CASCADE`, `method`, `subpath`, `query_string`, `headers_json JSONB`, `raw_body BYTEA`, `body_size_bytes INT`, `content_type`, `source_ip`, `hmac_verified BOOLEAN`, `is_redacted BOOL DEFAULT false`, `delivery_state CHECK ('captured','buffered','delivered','failed')`, `received_at`, `expires_at`.
   - Indexes: `idx_events_endpoint_time (endpoint_id, received_at DESC)`, `idx_events_expires (expires_at)`.
7. **`delivery_attempts`**: `id UUID PK`, `event_id UUID FK → events(id) CASCADE`, `endpoint_id UUID FK → endpoints(id) CASCADE`, `trigger_type CHECK ('live','buffer_drain','manual_replay','edited_replay','scheduled_replay','burst_test')`, `status CHECK ('success','http_error','timeout','tunnel_offline','network_error')`, `response_status_code INT`, `response_headers JSONB`, `response_body BYTEA`, `duration_ms INT DEFAULT 0`, `error_message`, `attempted_at`.
   - Indexes: `idx_attempts_event (event_id, attempted_at DESC)`, `idx_attempts_endpoint (endpoint_id, attempted_at DESC)`.

## Redis (`services/server/cmd/server/main.go`)
- Client: `github.com/redis/go-redis/v9` initialized via `redis.ParseURL(cfg.RedisURL)` and pinged at startup (5s timeout) and on `/api/v1/healthz` (3s timeout).
- Key patterns / Pub/Sub channels: *None active yet in Chunk 0 (added in Chunks 1, 3, 4, 6).*
