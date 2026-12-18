# Data Layer & Redis (Chunks 0–3)

## PostgreSQL Connection & Migrations (`services/server/internal/db/`)
- `db.Connect(ctx, databaseURL)` — `pgxpool` (`MaxConns=25`, `MinConns=2`, `MaxConnLifetime=30m`, `MaxConnIdleTime=5m`).
- `db.RunMigrations(ctx, pool, migrationsDir)` — Tracks applied `*.sql` files in `schema_migrations`, applies each in a transaction.
- `migrations/0001_init.sql` — 7 tables: `users`, `sessions`, `cli_tokens`, `device_codes`, `endpoints`, `events`, `delivery_attempts` + indexes.

## Repository Methods (`services/server/internal/db/`)
- **Sandbox & Events (`repo.go`):** `CreateSandboxEndpoint`, `GetEndpointBySlug`, `GetEndpointByID`, `CountEventsByEndpoint`, `InsertEvent`, `ListEvents` (`LATIN1` binary-safe search), `GetEventByID`.
- **Auth (`auth_repo.go`):**
  - `UpsertUserByGitHub`, `GetUserByID`.
  - `CreateSession`, `GetUserBySessionHash` (`expires_at > now()`), `DeleteSessionByHash`.
  - `GetUserByCLITokenHash` (`revoked_at IS NULL`, atomically updates `last_used_at`), `RevokeCLITokenByHash`.
  - `CreateDeviceCode` (normalizes `user_code` trim+uppercase).
  - `ApproveDeviceCodeWithToken` — **Single DB transaction**: `UPDATE device_codes ... WHERE user_code = $3 AND status = 'pending' AND expires_at > now()`, then `INSERT INTO cli_tokens` only if 1 row updated.
  - `ConsumeDeviceCode` — **Single DB transaction (`SELECT ... FOR UPDATE OF dc`)**: transitions `approved → consumed` and wipes `issued_token_enc = NULL` atomically.
- **Endpoint CRUD (`endpoints_repo.go`):** `ListEndpointsByUser`, `CreateEndpoint` (maps PG `23505` → `ErrSlugTaken`), `UpdateEndpoint` (`WHERE id = $8 AND user_id = $9 AND is_sandbox = false`), `DeleteEndpoint` (`WHERE id = $1 AND user_id = $2 AND is_sandbox = false`).
- **Delivery Attempts (`attempts_repo.go`):** `InsertDeliveryAttempt` (persists `trigger_type`, `status`, response status/headers/body, `duration_ms`, `error_message`), `UpdateEventDeliveryState` (`UPDATE events SET delivery_state = $1 WHERE id = $2`).

## Redis Key Patterns & Pub/Sub Channels (Chunks 1–3)
| Key / Channel | Type | TTL / Window | Purpose |
| :--- | :--- | :--- | :--- |
| `rl:sandbox:create:{ip}` | Counter (`INCR`) | `1h` (`3600s`) | Rate-limit `POST /api/v1/sandbox` (`10/hr/IP`). |
| `rl:sandbox:ingress:{endpoint_id}:{ip}` | Counter (`INCR`) | `1m` (`60s`) | Rate-limit sandbox ingress (`30 req/min/IP`), returns `429` + `Retry-After`. |
| `sse:endpoint:{endpoint_id}` | Pub/Sub Channel | N/A | Live `EventSummary` JSON frames fanned out to `GET /api/v1/endpoints/:id/stream`. |
| `tunnel:online:{endpoint_id}` | String (`<instanceID>:<connID>`) | `45s` (refreshed on pong) | Live tunnel presence; deleted via Lua compare-and-delete on disconnect so evicted CLI teardown cannot remove a superseding CLI's key. |
