<!--  --># SPEC.md — HookTap (Flagship v1 Engineering Specification)

> **Purpose:** This document is the single source of truth for building **HookTap** — a developer-first **Webhook Tunnel, Live Inspector & Replay Gateway** (Go Edge Server + Go CLI + Next.js Web Inspector + Distributed Job Scheduler integration). Every data model, wire protocol frame, edge case, security boundary, environment variable, and chunk-by-chunk build + test gate is defined here.
>
> **Execution Rule:** Build **strictly one Chunk at a time** (Chunk 0 → Chunk 6). Do **not** begin the next chunk until every automated and manual test in the current chunk's Verification Gate passes.

---

## 1. Product Summary & Core Value Proposition

**HookTap** solves webhook development pain in one command:
1. Run `hooktap connect 3000` to get a stable HTTPS ingress URL (`/in/<slug>` or optional `<slug>.domain.com`) that tunnels live webhooks from Stripe, Razorpay, GitHub, or WhatsApp straight to `localhost:3000`.
2. Every incoming request is captured with **exact raw bytes**, streamed live to the Next.js Inspector via **SSE**, and persisted in PostgreSQL.
3. If `localhost` is offline, HookTap **buffers** incoming webhooks and automatically drains them when the CLI reconnects.
4. Developers can **inspect**, **verify HMAC signatures**, **edit & re-sign payloads**, **replay single or bulk events**, **diff responses side-by-side**, and run **scheduled/burst idempotency tests** powered by the Distributed Job Scheduler.
5. Anyone visiting `/` without logging in can spin up an instant **Quick Capture Sandbox** (capture-only, 24h TTL) to fire a `curl` and see live streaming in under 5 seconds.

### Explicit Non-Goals (Out of Scope for v1)
* No raw TCP/SSH tunneling (HTTP/HTTPS webhooks only).
* No LLM/AI API calls or costs.
* No arbitrary server-side outbound HTTP forwarding to user-supplied public URLs (prevents SSRF; all delivery happens exclusively through the authenticated CLI tunnel to the user's own local target).
* No multi-user team RBAC or billing/Stripe subscriptions in v1.

---

## 2. Architecture & Tech Stack (Pinned Versions)

| Layer | Technology & Version | Notes |
| :--- | :--- | :--- |
| Edge Server & API | Go `1.27.5`, Gin `v1.12.0` | Single Go binary with clean internal packages: Ingress, WS Tunnel Hub, REST API, SSE, Scheduler Webhooks |
| WebSocket Library | `github.com/coder/websocket` (v1.8+) | Context-aware, zero-alloc-friendly, clean ping/pong & close-code support |
| CLI | Go `1.27.5`, `github.com/spf13/cobra` | Single static binary (`hooktap`) |
| Frontend | Next.js `16.5.2`, React `19.x`, TypeScript `5.x`, Tailwind CSS `4.x` | App Router, live SSE stream, syntax highlighting, side-by-side diff viewer |
| Database | PostgreSQL `17` (`github.com/jackc/pgx/v5`) | Raw-byte event store, attempts, endpoints, auth, encrypted secrets |
| Cache & Pub/Sub | Redis `7.4-alpine` (`github.com/redis/go-redis/v9`) | Route cache, SSE Pub/Sub, offline buffer queues, rate limits, local `JobDispatcher` |
| Job Scheduling | `JobDispatcher` seam (`redis` local / `scheduler` prod) | Connects to Distributed Job Scheduler via REST + HMAC-SHA256 webhooks |

```text
External Provider (Stripe / GitHub / Razorpay / curl)
                        │
                        ▼  HTTPS POST /in/<slug>  (or <slug>.domain.com)
        +---------------------------------------------------+
        |            HookTap Server (Go / Gin)              |
        |  ┌─────────────┐  ┌────────────┐  ┌────────────┐  |
        |  │ L7 Ingress  │  │ WS Tunnel  │  │ REST API & │  |
        |  │ & Raw Store │─▶│    Hub     │  │ SSE Stream │  |
        |  └──────┬──────┘  └─────┬──────┘  └─────┬──────┘  |
        +─────────┼───────────────┼───────────────┼─────────+
                  │               │ WSS (Mux)     │ HTTPS/SSE
         ┌────────┴────────┐      ▼               ▼
         ▼                 ▼  +--------+   +--------------+
  +-------------+   +------+  |hooktap |   | Next.js 16.5 |
  | PostgreSQL  |   |Redis |  |  CLI   |   | Web Inspector|
  | (Events,    |   |(Buf, |  +---+----+   +--------------+
  |  Attempts,  |   | SSE, |      │ HTTP
  |  Endpoints) |   | RL)  |      ▼
  +-------------+   +------+  localhost:3000
         ▲
         │  REST Submit / HMAC-SHA256 Webhook Callback
  +------+----------------------------------+
  | Distributed Job Scheduler (Staging/Prod)|
  | (Scheduled Replays, Burst Tests, Cron)  |
  +-----------------------------------------+
```

---

## 3. Edge-Case & Failure-Mode Matrix (Engineered Upfront)

Every known failure mode for webhook proxies and tunnels is accounted for here:

| Failure Mode / Edge Case | Engineered Solution |
| :--- | :--- |
| **Broken HMAC after JSON re-encoding** | Store exact `raw_body BYTEA` and raw headers untouched at ingress. Never re-serialize JSON before forwarding or signing. |
| **Redaction vs. Replay HMAC conflict** | Mask sensitive headers (`Authorization`, `Cookie`, custom) on UI display/export. If payload JSONPath redaction is enabled, set `events.is_redacted = true` so UI warns the user to re-sign with their test secret before replaying. |
| **Head-of-line blocking on single WS** | Multiplex concurrent HTTP requests over one WebSocket using UUID `request_id` correlation IDs. CLI dispatches each request on a bounded goroutine worker pool (`MAX_CONCURRENT_FORWARDS=16`). |
| **Memory exhaustion / giant webhooks** | Enforce `MAX_BODY_BYTES` (`2 MB` default; `100 KB` for Quick Capture) via `io.LimitReader` at ingress; return `413 Payload Too Large` immediately before buffering. |
| **Slow or hung `localhost` handler** | Server enforces `FORWARD_TIMEOUT_MS` (`25000ms` default). On timeout, return `504 Gateway Timeout` to provider, record attempt `status = 'timeout'`, and delete correlation entry from pending map to prevent leaks. |
| **CLI offline during live traffic** | Persist event in Postgres, push `event_id` to Redis list `buffer:{endpoint_id}` (capped at `500` items; oldest evicted if full), return `202 Accepted` (`X-HookTap-Status: buffered`) or `503 Service Unavailable` (per-endpoint toggle). |
| **Thundering herd on CLI reconnect** | Auto-drain buffered events with bounded concurrency (`5` in-flight max) and `50ms` pacing so a freshly restarted `localhost` server isn't overwhelmed. |
| **Zombie / half-open WebSockets** | Server sends WS Ping every `20s`, closes if no Pong within `10s`. CLI reconnects with jittered exponential backoff (`1s → 2s → 4s → ... → 30s`). New CLI connection for same endpoint cleanly supersedes old connection with WS close code `4001`. |
| **Hop-by-hop header corruption** | Strip RFC 9110 hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) on both ingress→CLI and CLI→provider paths. |
| **Quick Capture sandbox abuse** | IP rate limit (`30 req/min`), `100 KB` max body, max `100` events per sandbox endpoint, `24h` TTL swept by retention job, capture-only (no WS tunnel or replay). |
| **Secret leakage in logs/DB** | Encrypt endpoint signing secrets and CLI/GitHub tokens at rest with **AES-256-GCM** (`ENCRYPTION_KEY`). Never log raw headers, tokens, or signing secrets. |
| **Concurrent replay / double-trigger** | Use idempotency keys on scheduler-dispatched replays (`replay:{job_id}:{event_id}`) and bounded worker pools for burst tests (max `100` events per burst). |

---

## 4. Monorepo Layout & Environment Variables

```text
hooktap/
├── SPEC.md
├── .env.example
├── docker-compose.yml
├── Makefile
├── migrations/
│   └── 0001_init.sql
├── services/
│   └── server/                     # Go 1.27.5 (Ingress + WS Tunnel Hub + API + SSE + Jobs)
│       ├── go.mod
│       ├── Dockerfile
│       ├── cmd/server/main.go
│       └── internal/
│           ├── config/config.go
│           ├── crypto/aes.go       # AES-256-GCM + SHA-256 token hashing
│           ├── db/                 # pgxpool + migrations + repository queries
│           ├── auth/               # GitHub OAuth + CLI Device Code flow + session/PAT middleware
│           ├── ingress/            # Path & optional wildcard subdomain router, raw capture, hop-by-hop strip
│           ├── tunnel/             # WS Hub, multiplexed framing, heartbeat, correlation map, auto-drain
│           ├── hmac/               # Verify & re-sign presets (GitHub, Stripe, Razorpay, Generic)
│           ├── redaction/          # Header masking + optional JSONPath payload redactor
│           ├── dispatcher/         # JobDispatcher interface (redis & scheduler REST adapters)
│           ├── jobs/               # HMAC-SHA256 /internal/jobs/* + Redis consumer (replay, burst, retention)
│           ├── sse/                # Redis Pub/Sub -> Gin SSE stream
│           └── handler/            # REST API handlers (endpoints, events, replays, sandbox, health)
├── cli/
│   └── hooktap/                    # Go 1.27.5 CLI binary
│       ├── go.mod
│       ├── main.go
│       ├── cmd/                    # root, login, logout, connect, status, replay
│       └── internal/
│           ├── config/             # ~/.config/hooktap/config.json (0600 perms)
│           ├── client/             # REST client + WS multiplexed tunnel client + backoff
│           └── forwarder/          # Localhost HTTP forwarder + header sanitizer
└── apps/
    └── web/                        # Next.js 16.5.2 (App Router, TS, Tailwind)
        ├── package.json
        ├── app/
        │   ├── page.tsx            # Landing + Quick Capture Sandbox (zero-login)
        │   ├── device/page.tsx     # CLI Device Code approval page
        │   ├── dashboard/page.tsx  # Endpoints list, tunnel status, create modal
        │   └── endpoints/[id]/page.tsx # Live SSE Inspector, Diff, Edit & Re-Sign, Bulk/Burst Replay
        ├── components/             # EventList, EventDetail, DiffViewer, ResignModal, BurstModal, CurlBox
        └── lib/                    # Typed REST & SSE clients
```

### Environment Variables (`.env.example`)
| Variable | Default (Dev) | Required | Description |
| :--- | :--- | :--- | :--- |
| `APP_ENV` | `development` | Yes | `development` \| `test` \| `production` |
| `SERVER_PORT` | `8080` | Yes | Go server HTTP/WS port |
| `WEB_ORIGIN` | `http://localhost:3000` | Yes | Allowed CORS origin & OAuth callback redirect |
| `INGRESS_BASE_URL` | `http://localhost:8080` | Yes | Base URL shown for `/in/<slug>` |
| `WILDCARD_INGRESS_DOMAIN` | *(empty)* | No | Optional subdomain mode (e.g., `in.hooktap.dev`) |
| `DATABASE_URL` | `postgres://postgres:postgres@postgres:5432/hooktap?sslmode=disable` | Yes | PostgreSQL connection string |
| `REDIS_URL` | `redis://redis:6379/0` | Yes | Redis connection string |
| `ENCRYPTION_KEY` | *(32-byte hex in dev)* | Yes | AES-256-GCM key for signing secrets & tokens |
| `SESSION_SECRET` | *(32-byte hex in dev)* | Yes | Signs OAuth state cookies |
| `GITHUB_CLIENT_ID` | *(empty)* | Chunk 2+ | GitHub OAuth / App Client ID |
| `GITHUB_CLIENT_SECRET` | *(empty)* | Chunk 2+ | GitHub OAuth / App Client Secret |
| `MAX_BODY_BYTES` | `2097152` | No | `2 MB` max ingress body (`102400` for sandbox) |
| `FORWARD_TIMEOUT_MS` | `25000` | No | Max wait for `localhost` response |
| `BUFFER_MAX_EVENTS` | `500` | No | Max offline buffered events per endpoint |
| `EVENT_RETENTION_DAYS` | `7` | No | Default retention window for authenticated events (`24h` for sandbox) |
| `DISPATCHER` | `redis` | Yes | `redis` (local/CI) \| `scheduler` (Distributed Job Scheduler) |
| `SCHEDULER_API_URL` | *(empty)* | If `scheduler` | Distributed Job Scheduler REST base URL |
| `SCHEDULER_API_KEY` | *(empty)* | If `scheduler` | API key for submitting jobs |
| `SCHEDULER_WEBHOOK_SECRET` | `dev-webhook-secret` | Yes | HMAC-SHA256 secret for `/internal/jobs/*` |
| `SERVER_PUBLIC_URL` | `http://server:8080` | If `scheduler` | Callback base URL registered with scheduler |

---

## 5. Database Schema (`migrations/0001_init.sql`)

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Users (GitHub authenticated)
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    github_id     BIGINT UNIQUE NOT NULL,
    github_handle TEXT NOT NULL,
    avatar_url    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Browser sessions (HttpOnly cookie)
CREATE TABLE sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash BYTEA UNIQUE NOT NULL, -- SHA-256
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_sessions_user ON sessions (user_id);

-- 3. CLI Personal Access Tokens (issued via Device Code flow)
CREATE TABLE cli_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL DEFAULT 'cli',
    token_prefix TEXT NOT NULL,            -- e.g. "ht_live_a1b2"
    token_hash   BYTEA UNIQUE NOT NULL,    -- SHA-256
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_cli_tokens_user ON cli_tokens (user_id);

-- 4. OAuth Device Codes for `hooktap login`
CREATE TABLE device_codes (
    device_code_hash BYTEA PRIMARY KEY,
    user_code        TEXT UNIQUE NOT NULL, -- e.g. "ABCD-1234"
    status           TEXT NOT NULL CHECK (status IN ('pending','approved','denied','consumed')),
    user_id          UUID REFERENCES users(id) ON DELETE CASCADE,
    issued_token_enc BYTEA,                -- AES-256-GCM encrypted raw token until polled once
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 5. Webhook Endpoints (both user-owned and zero-login Quick Capture sandboxes)
CREATE TABLE endpoints (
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
CREATE INDEX idx_endpoints_user ON endpoints (user_id);
CREATE INDEX idx_endpoints_expires ON endpoints (expires_at) WHERE expires_at IS NOT NULL;

-- 6. Captured Webhook Events (immutable raw ingress snapshot)
CREATE TABLE events (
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
CREATE INDEX idx_events_endpoint_time ON events (endpoint_id, received_at DESC);
CREATE INDEX idx_events_expires ON events (expires_at);

-- 7. Delivery Attempts (initial tunnel forward, auto-drain, manual replay, scheduled/burst replay)
CREATE TABLE delivery_attempts (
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
CREATE INDEX idx_attempts_event ON delivery_attempts (event_id, attempted_at DESC);
CREATE INDEX idx_attempts_endpoint ON delivery_attempts (endpoint_id, attempted_at DESC);
```

---

## 6. Multiplexed WebSocket Tunnel Wire Protocol

Endpoint: `GET /ws/tunnel?endpoint=<slug>` with header `Authorization: Bearer <cli_token>`.

All frames are JSON envelopes (with `body_b64` base64-encoded raw bytes so arbitrary binary/UTF-8 payloads survive intact without JSON escaping corruption):

```json
// Server -> CLI: Forward an HTTP request
{
  "type": "http_request",
  "request_id": "req_01J...",
  "event_id": "evt_uuid",
  "trigger_type": "live",
  "method": "POST",
  "subpath": "/stripe",
  "query_string": "env=test",
  "headers": { "Content-Type": ["application/json"], "Stripe-Signature": ["t=..."] },
  "body_b64": "eyJpZCI6ImV2dF8xMjMifQ=="
}

// CLI -> Server: Response from localhost
{
  "type": "http_response",
  "request_id": "req_01J...",
  "status_code": 200,
  "headers": { "Content-Type": ["application/json"] },
  "body_b64": "eyJvayI6dHJ1ZX0=",
  "duration_ms": 34,
  "error": ""
}
```
* **Control frames:** Standard WebSocket `Ping` / `Pong` every `20s` (timeout `10s`).
* **Close codes:** `4001` = Superseded by newer CLI connection; `4002` = Invalid/revoked token; `4003` = Endpoint not owned by user.

---

## 7. Chunk-by-Chunk Build & Verification Plan

> **Strict Workflow:** Complete all tasks in **Chunk N**, run every test in **Chunk N's Verification Gate**, confirm 100% pass, and only then proceed to **Chunk N+1**.

---

### CHUNK 0 — Monorepo Skeleton, Docker Compose, Schema & Healthcheck

#### Build Scope
* Create the monorepo directory structure (`services/server`, `cli/hooktap`, `apps/web`, `migrations`, `Makefile`, `.env.example`).
* Write `docker-compose.yml` with `postgres:17-alpine`, `redis:7.4-alpine`, `server` (`golang:1.27.5-alpine`), and `web` (`node:22-alpine`).
* Implement `migrations/0001_init.sql` and automatic migration runner on server startup (or `make migrate`).
* Implement `services/server/internal/config`, `internal/crypto/aes.go` (AES-256-GCM + SHA-256), `internal/db` (`pgxpool`), and `GET /api/v1/healthz` (pings Postgres + Redis).
* Scaffold `apps/web` (Next.js `16.5.2`, Tailwind CSS 4) and `cli/hooktap` (`hooktap --version`).

#### Verification Gate (Chunk 0)
1. `docker compose up --build -d` brings `postgres`, `redis`, `server`, and `web` healthy.
2. `curl -sf http://localhost:8080/api/v1/healthz` returns `200 {"status":"ok","postgres":"ok","redis":"ok"}`.
3. `go test ./services/server/internal/crypto/...` verifies AES-256-GCM round-trip encryption/decryption and tampered-ciphertext rejection.
4. `psql` confirms all 7 tables (`users`, `sessions`, `cli_tokens`, `device_codes`, `endpoints`, `events`, `delivery_attempts`) exist with indexes.
5. `cd cli/hooktap && go build -o bin/hooktap . && ./bin/hooktap --version` succeeds.

---

### CHUNK 1 — L7 Ingress Proxy, Raw-Byte Capture, SSE Stream & Quick Capture Sandbox

#### Build Scope
* Implement **Quick Capture Sandbox** creation (`POST /api/v1/sandbox`) — creates an anonymous `endpoints` row (`is_sandbox=true`, `expires_at = now() + 24h`), IP rate-limited via Redis (`10/hr/IP`).
* Implement **L7 Ingress Handler** (`ANY /in/:slug` and `ANY /in/:slug/*subpath`, plus optional `WILDCARD_INGRESS_DOMAIN` host-header routing middleware):
  * Enforce `MAX_BODY_BYTES` (`100 KB` for sandbox, `2 MB` for normal endpoints) via `io.LimitReader`; return `413` on exceed.
  * Preserve exact `raw_body BYTEA`, raw headers, query string, method, `source_ip`.
  * Persist into `events` with `delivery_state = 'captured'`, publish event summary to Redis Pub/Sub `sse:endpoint:{endpoint_id}`.
  * Return `200 OK` with `X-HookTap-Event-Id: <uuid>` for sandbox endpoints.
* Implement **SSE Stream** (`GET /api/v1/endpoints/:id/stream`) forwarding Redis Pub/Sub events with `15s` keepalive comments.
* Implement `GET /api/v1/endpoints/:id/events` (paginated, filterable by `method`, `delivery_state`, `q`) and `GET /api/v1/events/:id` (masks headers listed in `masked_headers` for display while keeping raw bytes intact in DB).
* Build Landing Page (`apps/web/app/page.tsx`) with instant **Quick Capture Sandbox** (1-click creates sandbox, displays copyable `curl` command, streams incoming requests live via SSE).

#### Verification Gate (Chunk 1)
1. **Unit & Integration Tests (`go test ./services/server/internal/ingress/...`):**
   * Exact raw bytes (including whitespace, key ordering, and arbitrary binary bytes) stored in `events.raw_body` match the HTTP request byte-for-byte.
   * Sending `101 KB` to a sandbox endpoint returns `413 Payload Too Large`.
   * Exceeding `30 req/min` on a sandbox endpoint returns `429 Too Many Requests` with `Retry-After`.
2. **End-to-End Test:** Open `http://localhost:3000`, click "Create Quick Capture", run the displayed `curl -X POST` in terminal, verify the event appears live in the browser via SSE within `< 500ms` with `Authorization` header masked.

---

### CHUNK 2 — GitHub OAuth, CLI Device-Code Auth & Endpoint CRUD

#### Build Scope
* Implement **GitHub OAuth** (`GET /api/v1/auth/github/login`, `GET /api/v1/auth/github/callback`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`) with signed CSRF state cookie and `HttpOnly` `ht_session` cookie (SHA-256 hashed in `sessions`). Include a `DEV_LOGIN_BYPASS=true` test-only helper when `APP_ENV=test` for CI.
* Implement **CLI Device Code Flow**:
  * `POST /api/v1/auth/device/start` → returns `{ device_code, user_code, verification_url, interval_sec, expires_in }`.
  * `POST /api/v1/auth/device/approve` (requires browser session) → approves `user_code`, generates `ht_live_<random>` CLI token, stores SHA-256 in `cli_tokens` and AES-256-GCM encrypted copy in `device_codes.issued_token_enc`.
  * `POST /api/v1/auth/device/poll` → returns `authorization_pending`, `expired_token`, or `200 { token, github_handle }` (marks `consumed` and wipes `issued_token_enc` immediately after first read).
* Implement **Endpoint CRUD** (`/api/v1/endpoints` `GET/POST`, `/api/v1/endpoints/:id` `GET/PATCH/DELETE`):
  * Strict ownership check (`endpoint.user_id == auth_user.id`).
  * Encrypt `hmac_secret` via AES-256-GCM on create/update; never return plaintext secret in `GET` responses (return `has_hmac_secret: true`).
* Build `/device` approval page and `/dashboard` endpoint list/create page in `apps/web`.

#### Verification Gate (Chunk 2)
1. **Auth Tests (`go test ./services/server/internal/auth/...`):**
   * Unauthenticated requests to `/api/v1/endpoints` return `401`.
   * User B attempting to `GET`/`PATCH`/`DELETE` User A's endpoint returns `403`/`404`.
   * Device code flow: `start` → `poll` (`authorization_pending`) → `approve` → `poll` (returns token once) → second `poll` fails (`consumed`).
   * Revoked CLI token returns `401`.
   * `GET /api/v1/endpoints/:id` never leaks `encrypted_hmac_secret` or plaintext secret.

---

### CHUNK 3 — Multiplexed WebSocket Tunnel Hub & `hooktap` Go CLI

#### Build Scope
* Implement **Tunnel Hub** (`services/server/internal/tunnel`):
  * `GET /ws/tunnel?endpoint=<slug>` authenticates `Authorization: Bearer <cli_token>`, verifies endpoint ownership, registers active tunnel in memory map + sets Redis key `tunnel:online:{endpoint_id}` (TTL `45s`, refreshed on pong).
  * Supersedes any existing connection for the same endpoint cleanly with close code `4001`.
  * `Forward(ctx, endpointID, reqFrame)` registers `chan ResponseFrame` in correlation map under `request_id`, writes JSON frame to WS with write mutex, awaits response or `FORWARD_TIMEOUT_MS` (`25s`), strips RFC 9110 hop-by-hop headers, records `delivery_attempts` (`trigger_type='live'`), and returns status/headers/body to external caller.
* Implement **`hooktap` CLI (`cli/hooktap`)**:
  * `hooktap login`: Runs Device Code flow, prints `user_code` + URL, polls until approved, saves token to `~/.config/hooktap/config.json` (`0600`).
  * `hooktap logout`: Revokes token and removes local config.
  * `hooktap connect <port|url> [--endpoint <slug>]`: Connects to `/ws/tunnel`, handles Ping/Pong, multiplexes incoming `http_request` frames across a bounded goroutine pool (`16` workers), forwards to `http://127.0.0.1:<port><subpath>?<query>`, preserves raw bytes, prints colored request/response log lines, and reconnects on drop with jittered exponential backoff (`1s..30s`).
  * `hooktap status`: Shows authenticated user, active endpoints, and online/offline state.

#### Verification Gate (Chunk 3)
1. **Multiplexing & Concurrency Test (`go test -race ./services/server/internal/tunnel/...`):**
   * Fire 20 concurrent requests where Request #1 sleeps `2s` on a mock local server and Requests #2–#20 return in `10ms`: verify #2–#20 finish in `< 200ms` (zero head-of-line blocking) and `-race` reports zero data races.
   * Mock local server hanging `> FORWARD_TIMEOUT_MS` returns `504 Gateway Timeout`, records `status='timeout'`, and leaves `0` leaked entries in the pending correlation map.
   * Connecting a second CLI for the same endpoint closes the first with `4001`.
2. **End-to-End CLI Test:** Run a local echo server on `:4000`, run `hooktap connect 4000 --endpoint <slug>`, send `curl -X POST http://localhost:8080/in/<slug>/test -d '{"hello":"world"}'`, verify `200` response from `:4000` flows back to `curl` AND appears in Postgres `delivery_attempts`.

---

### CHUNK 4 — Offline Buffering, Auto-Drain, HMAC Verify/Re-Sign & Replay Engine

#### Build Scope
* **Offline Buffering:**
  * When ingress hits an endpoint with no active WS tunnel: persist event with `delivery_state = 'buffered'`, `RPUSH buffer:{endpoint_id} <event_id>` (trim to `BUFFER_MAX_EVENTS=500`), return `endpoint.offline_status_code` (`202` or `503`) with header `X-HookTap-Status: buffered`.
  * On CLI WS connect: spawn background drain goroutine that `LPOP`s `buffer:{endpoint_id}` and forwards through the tunnel with concurrency `5` and `50ms` pacing, recording `delivery_attempts` (`trigger_type='buffer_drain'`) and updating `events.delivery_state`.
* **HMAC Engine (`services/server/internal/hmac`):**
  * Verify on ingress (if `hmac_provider != 'none'` and secret configured) and store `events.hmac_verified`:
    * `github`: `X-Hub-Signature-256` = `sha256=<hex(HMAC-SHA256(secret, raw_body))>`
    * `stripe`: `Stripe-Signature` = `t=<ts>,v1=<hex(HMAC-SHA256(secret, ts + "." + raw_body))>`
    * `razorpay`: `X-Razorpay-Signature` = `<hex(HMAC-SHA256(secret, raw_body))>`
    * `generic`: `<hmac_header_name>` = `sha256=<hex(HMAC-SHA256(secret, raw_body))>`
  * Re-sign helper for edited payloads (generates fresh timestamp for Stripe).
* **Replay APIs & CLI:**
  * `POST /api/v1/events/:id/replay`: Replays exact stored raw bytes through active tunnel (`409 TUNNEL_OFFLINE` if disconnected). Optional body `{ edited_body, edited_headers, resign_with_secret: bool }` for `edited_replay`.
  * `GET /api/v1/events/:id/attempts`: Returns all delivery attempts ordered newest-first for side-by-side response diffing.
  * `hooktap replay <event_id>` CLI command.

#### Verification Gate (Chunk 4)
1. **HMAC Unit Tests (`go test ./services/server/internal/hmac/...`):** Golden test vectors pass for GitHub, Stripe, Razorpay, and Generic verification AND re-signing; 1-byte body tampering fails verification.
2. **Offline Buffer & Drain Test:** Disconnect CLI, send 5 webhooks → verify all 5 return `202` (`X-HookTap-Status: buffered`), reconnect CLI → verify all 5 auto-drain to `localhost`, `delivery_attempts` has 5 `buffer_drain` rows, and `buffer:{endpoint_id}` is empty.
3. **Edit & Re-Sign Replay Test:** Edit a captured Stripe payload, replay with `resign_with_secret: true` → verify `localhost` receives a valid `Stripe-Signature` matching the edited bytes and a new `edited_replay` attempt is recorded.

---

### CHUNK 5 — Next.js `16.5.2` Full Web Inspector UI

#### Build Scope
* **`/endpoints/[id]` (Main Inspector Workspace):**
  * Live status bar: Endpoint URL (1-click copy), CLI Online/Offline badge, Buffered Queue count, `hooktap connect` quick command.
  * Left pane: Live SSE **EventList** with filters (HTTP method, delivery state, HMAC valid/invalid, search query).
  * Right pane (**EventDetail**):
    * Tabs: **Request** (Headers with mask toggle + Raw/Pretty JSON Body + **Copy as cURL**), **Attempts & Diff** (timeline of all attempts + **Side-by-Side Response Diff** comparing any two attempts' status, latency, headers, and body), **Settings** (offline `202`/`503` toggle, HMAC provider + secret, masked headers, JSONPath redaction).
    * Action bar: **1-Click Replay**, **Edit & Re-Sign Modal** (shows warning banner if `is_redacted == true`), and **Bulk / Scheduled / Burst Replay Modal**.
* Keyboard shortcuts: `j`/`k` navigate events, `r` replays selected event, `/` focuses filter bar.

#### Verification Gate (Chunk 5)
1. `cd apps/web && npm run lint && npm run typecheck && npm run build` passes with zero errors.
2. Manual/Playwright UI smoke check:
   * Live webhook streams into `/endpoints/[id]` without page refresh.
   * Clicking **Replay** after changing `localhost` from returning `500` to `200` shows both attempts in **Attempts & Diff** with clean side-by-side status/body diff.
   * **Copy as cURL** produces a valid runnable `curl` command.

---

### CHUNK 6 — Distributed Job Scheduler Integration, Burst/Scheduled Replays, Redaction & Retention

#### Build Scope
* **PII / JSONPath Redaction (`services/server/internal/redaction`):**
  * On ingress, if `endpoint.redact_json_paths` is non-empty and content-type is JSON, replace matched fields with `"[REDACTED]"`, set `events.is_redacted = true` (run HMAC verification *before* redaction so `hmac_verified` remains accurate).
* **`JobDispatcher` Seam (`services/server/internal/dispatcher`):**
  * `DISPATCHER=redis`: Local Redis lists + delayed ZSET (`queue:jobs:delayed`) polled every `1s`.
  * `DISPATCHER=scheduler`: Submits jobs to `${SCHEDULER_API_URL}/v1/jobs` (`Authorization: Bearer ${SCHEDULER_API_KEY}`, `Idempotency-Key`) targeting `${SERVER_PUBLIC_URL}/internal/jobs/*`.
* **Internal Job Webhooks (`services/server/internal/jobs`):**
  * Verify `X-Scheduler-Timestamp` ($\le 5\text{m}$ skew) and `X-Scheduler-Signature` (`sha256=` HMAC-SHA256 over `timestamp + "." + raw_body`).
  * `POST /internal/jobs/replay`: Executes delayed/scheduled replay (or bulk replay of up to `50` failed events).
  * `POST /internal/jobs/burst`: Fires up to `100` concurrent copies of a captured event (configurable concurrency `1..20`) at the active tunnel to test `localhost` idempotency; returns aggregate latency/status summary.
  * `POST /internal/jobs/retention`: Cron sweep deleting expired `events` (`expires_at < now()`) and expired sandbox `endpoints`.
* **API Endpoints:** `POST /api/v1/events/:id/schedule-replay` (`{ delay_sec }`), `POST /api/v1/endpoints/:id/bulk-replay` (`{ event_ids }`), `POST /api/v1/events/:id/burst` (`{ count, concurrency }`).

#### Verification Gate (Chunk 6)
1. **Redaction Test (`go test ./services/server/internal/redaction/...`):** HMAC verification runs *before* redaction (`hmac_verified == true`), stored `raw_body` has `"[REDACTED]"` at configured JSONPaths, and `is_redacted == true`.
2. **HMAC Webhook Security Test:** Tampered signature or timestamp older than `5m` on `/internal/jobs/*` returns `401`.
3. **Scheduled & Burst Replay Test:**
   * Schedule a replay with `delay_sec: 3` → verify it executes after ~3s and records `trigger_type='scheduled_replay'`.
   * Run a burst test (`count: 20, concurrency: 5`) → verify 20 `burst_test` attempts are recorded with aggregate status counts.
4. **Retention Test:** Insert an event with `expires_at = now() - interval '1 hour'`, invoke `/internal/jobs/retention`, verify it is deleted while unexpired events remain.

---

## 8. Kickoff Prompt for Neon 4 (Chunk 0)

> Read `SPEC.md` completely. Implement **Chunk 0 only** (Monorepo Skeleton, Docker Compose, `migrations/0001_init.sql`, AES-256-GCM crypto helper, `/api/v1/healthz`, Next.js `16.5.2` shell, and `cli/hooktap` skeleton). Do not implement Chunks 1–6 yet. Run every check in **Chunk 0's Verification Gate** and report the exact command outputs before stopping.