# Data Layer & Redis (Chunks 0–1)

## PostgreSQL Connection & Migrations (`services/server/internal/db/`)
- `db.Connect(ctx, databaseURL)` — `pgxpool` (`MaxConns=25`, `MinConns=2`, `MaxConnLifetime=30m`, `MaxConnIdleTime=5m`).
- `db.RunMigrations(ctx, pool, migrationsDir)` — Tracks applied `*.sql` files in `schema_migrations`, applies each in a transaction.
- `migrations/0001_init.sql` — 7 tables: `users`, `sessions`, `cli_tokens`, `device_codes`, `endpoints`, `events`, `delivery_attempts` + indexes (`pgcrypto` extension).

## Repository Methods (`services/server/internal/db/repo.go`)
- `CreateSandboxEndpoint(ctx, slug, name, expiresAt) (*Endpoint, error)` — Inserts `is_sandbox=true`, `user_id=NULL`, `expires_at`.
- `GetEndpointBySlug(ctx, slug) (*Endpoint, error)` / `GetEndpointByID(ctx, id) (*Endpoint, error)` — Excludes expired endpoints (`expires_at IS NULL OR expires_at > now()`), returns `db.ErrNotFound`.
- `CountEventsByEndpoint(ctx, endpointID) (int, error)` — Used to enforce sandbox `100` event cap.
- `InsertEvent(ctx, ev *Event) error` — Persists exact `raw_body BYTEA` and `headers_json JSONB`, sets `ev.ID` & `ev.ReceivedAt`.
- `ListEvents(ctx, EventFilter) ([]EventSummary, int, error)` — Paginated (`limit` 1..100, default 50), ordered `received_at DESC`, filters by `method`, `delivery_state`, and `q` (uses `convert_from(raw_body, 'LATIN1') ILIKE` for `<= 64 KB` bodies so binary payloads never error on UTF-8 decoding).
- `GetEventByID(ctx, id) (*Event, *Endpoint, error)` — Joins `events` and `endpoints` so caller has `masked_headers`.

## Redis Key Patterns & Pub/Sub Channels (Chunk 1)
| Key / Channel | Type | TTL / Window | Purpose |
| :--- | :--- | :--- | :--- |
| `rl:sandbox:create:{ip}` | Counter (`INCR`) | `1h` (`3600s`) | Rate-limit `POST /api/v1/sandbox` (`10/hr/IP`). |
| `rl:sandbox:ingress:{endpoint_id}:{ip}` | Counter (`INCR`) | `1m` (`60s`) | Rate-limit sandbox ingress (`30 req/min/IP`), returns `429` + `Retry-After`. |
| `sse:endpoint:{endpoint_id}` | Pub/Sub Channel | N/A | Live `EventSummary` JSON frames fanned out to `GET /api/v1/endpoints/:id/stream`. |
