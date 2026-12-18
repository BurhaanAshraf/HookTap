CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Users (GitHub authenticated)
CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    github_id     BIGINT UNIQUE NOT NULL,
    github_handle TEXT NOT NULL,
    avatar_url    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Browser sessions (HttpOnly cookie)
CREATE TABLE IF NOT EXISTS sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash BYTEA UNIQUE NOT NULL, -- SHA-256
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);

-- 3. CLI Personal Access Tokens (issued via Device Code flow)
CREATE TABLE IF NOT EXISTS cli_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL DEFAULT 'cli',
    token_prefix TEXT NOT NULL,            -- e.g. "ht_live_a1b2"
    token_hash   BYTEA UNIQUE NOT NULL,    -- SHA-256
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cli_tokens_user ON cli_tokens (user_id);

-- 4. OAuth Device Codes for `hooktap login`
CREATE TABLE IF NOT EXISTS device_codes (
    device_code_hash BYTEA PRIMARY KEY,
    user_code        TEXT UNIQUE NOT NULL, -- e.g. "ABCD-1234"
    status           TEXT NOT NULL CHECK (status IN ('pending','approved','denied','consumed')),
    user_id          UUID REFERENCES users(id) ON DELETE CASCADE,
    issued_token_enc BYTEA,                -- AES-256-GCM encrypted raw token until polled once
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 5. Webhook Endpoints (both user-owned and zero-login Quick Capture sandboxes)
CREATE TABLE IF NOT EXISTS endpoints (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID REFERENCES users(id) ON DELETE CASCADE, -- NULL for Quick Capture sandbox
    slug                    TEXT UNIQUE NOT NULL, -- URL-safe random or custom slug
    name                    TEXT NOT NULL,
    is_sandbox              BOOLEAN NOT NULL DEFAULT false,
    offline_status_code     SMALLINT NOT NULL DEFAULT 202 CHECK (offline_status_code IN (202, 503)),
    hmac_provider           TEXT NOT NULL DEFAULT 'none' CHECK (hmac_provider IN ('none','github','stripe','razorpay','generic')),
    hmac_header_name        TEXT,                 -- used when hmac_provider = 'generic'
    encrypted_hmac_secret   BYTEA,                -- AES-256-GCM
    redact_json_paths       JSONB NOT NULL DEFAULT '[]'::jsonb, -- e.g. ["$.card.number", "$.password"]
    masked_headers          JSONB NOT NULL DEFAULT '["authorization","cookie","x-api-key"]'::jsonb,
    expires_at              TIMESTAMPTZ,          -- 24h TTL for sandbox endpoints; NULL for user endpoints
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_endpoints_user ON endpoints (user_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_expires ON endpoints (expires_at) WHERE expires_at IS NOT NULL;

-- 6. Captured Webhook Events (immutable raw ingress snapshot)
CREATE TABLE IF NOT EXISTS events (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id        UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    method             TEXT NOT NULL,
    subpath            TEXT NOT NULL DEFAULT '',
    query_string       TEXT NOT NULL DEFAULT '',
    headers_json       JSONB NOT NULL,            -- map[string][]string
    raw_body           BYTEA NOT NULL,            -- exact raw bytes (or redacted bytes if is_redacted=true)
    body_size_bytes    INT NOT NULL,
    content_type       TEXT NOT NULL DEFAULT '',
    source_ip          TEXT NOT NULL DEFAULT '',
    hmac_verified      BOOLEAN,                   -- NULL if hmac_provider='none', true/false otherwise
    is_redacted        BOOLEAN NOT NULL DEFAULT false,
    delivery_state     TEXT NOT NULL CHECK (delivery_state IN ('captured','buffered','delivered','failed')),
    received_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_time ON events (endpoint_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_expires ON events (expires_at);

-- 7. Delivery Attempts (initial tunnel forward, auto-drain, manual replay, scheduled/burst replay)
CREATE TABLE IF NOT EXISTS delivery_attempts (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id             UUID NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    endpoint_id          UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    trigger_type         TEXT NOT NULL CHECK (trigger_type IN ('live','buffer_drain','manual_replay','edited_replay','scheduled_replay','burst_test')),
    status               TEXT NOT NULL CHECK (status IN ('success','http_error','timeout','tunnel_offline','network_error')),
    response_status_code INT,
    response_headers     JSONB,
    response_body        BYTEA,
    duration_ms          INT NOT NULL DEFAULT 0,
    error_message        TEXT,
    attempted_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_attempts_event ON delivery_attempts (event_id, attempted_at DESC);
CREATE INDEX IF NOT EXISTS idx_attempts_endpoint ON delivery_attempts (endpoint_id, attempted_at DESC);
