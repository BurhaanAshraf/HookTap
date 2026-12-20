# Data Layer & Redis (Chunks 0–7)

## PostgreSQL Connection & Migrations (`services/server/internal/db/`)
- `db.Connect(ctx, databaseURL)` — `pgxpool` (`MaxConns=25`, `MinConns=2`, `MaxConnLifetime=30m`, `MaxConnIdleTime=5m`).
- `db.RunMigrations(ctx, pool, migrationsDir)` — Tracks applied `*.sql` files in `schema_migrations`, applies each in a transaction.
- `migrations/0001_init.sql` — 7 tables: `users`, `sessions`, `cli_tokens`, `device_codes`, `endpoints`, `events`, `delivery_attempts` + indexes.
- `migrations/0002_hmac_enforce.sql` — Additive migration adding `endpoints.hmac_enforce BOOLEAN NOT NULL DEFAULT FALSE`.

## Repository Methods (`services/server/internal/db/`)
- **Sandbox & Events (`repo.go`):** `CreateSandboxEndpoint`, `GetEndpointBySlug`, `GetEndpointByID`, `CountEventsByEndpoint`, `InsertEvent`, `InsertEventWithCap` (transactional `pg_advisory_xact_lock(hashtext(endpoint_id))` + `COUNT(*) < maxEvents` + `INSERT`, returning `ErrSandboxEventCapReached`), `ListEvents` (NUL-safe `LATIN1` binary search via `position(decode('00','hex'))` + hex-pair filter), `GetEventByID` (filters expired events & expired sandbox endpoints). All UUID lookups map PG `22P02` → `ErrInvalidID`.
- **Auth (`auth_repo.go`):**
  - `UpsertUserByGitHub`, `GetUserByID`.
  - `CreateSession`, `GetUserBySessionHash` (`expires_at > now()`), `DeleteSessionByHash`.
  - `GetUserByCLITokenHash` (`revoked_at IS NULL`, atomically updates `last_used_at`), `RevokeCLITokenByHash`.
  - `CreateDeviceCode` (normalizes `user_code` trim+uppercase).
  - `ApproveDeviceCodeWithToken` — **Single DB transaction**: `UPDATE device_codes ... WHERE user_code = $3 AND status = 'pending' AND expires_at > now()`, then `INSERT INTO cli_tokens` only if 1 row updated.
  - `DenyDeviceCode` — Atomically sets `status = 'denied'`, `issued_token_enc = NULL` on a pending unexpired row (returns `ErrDeviceCodeInvalidOrExpired` if 0 rows).
  - `ConsumeDeviceCode` — **Single DB transaction (`SELECT ... FOR UPDATE OF dc`)**: transitions `approved → consumed` and wipes `issued_token_enc = NULL` atomically (`denied` → `ErrDeviceCodeDenied`).
- **Endpoint CRUD (`endpoints_repo.go`):** `ListEndpointsByUser`, `CreateEndpoint` (maps PG `23505` → `ErrSlugTaken`), `UpdateEndpoint` (`WHERE id = $9 AND user_id = $10 AND is_sandbox = false`), `DeleteEndpoint` (`WHERE id = $1 AND user_id = $2 AND is_sandbox = false`). All `Endpoint` queries plumb `hmac_enforce`.
- **Delivery Attempts (`attempts_repo.go`):** `InsertDeliveryAttempt` (`trigger_type` in `'live'|'buffer_drain'|'manual_replay'|'edited_replay'|'scheduled_replay'|'burst_test'`), `UpdateEventDeliveryState`, `ListDeliveryAttemptsByEvent` (ordered `attempted_at DESC, id DESC`).
- **Retention & Bulk Verification (`retention_repo.go`):** `DeleteExpiredEvents` (`WHERE expires_at < now()`), `DeleteExpiredSandboxEndpoints` (`WHERE is_sandbox = true AND expires_at < now()`), `GetEventsByIDsForEndpoint` (`ANY($2::uuid[])`, maps PG `22P02` → `ErrInvalidID`).

## Redis Key Patterns & Pub/Sub Channels (Chunks 1–7)
| Key / Channel | Type | TTL / Window | Purpose |
| :--- | :--- | :--- | :--- |
| `rl:sandbox:create:{ip}` | Counter (Lua `INCR`+`EXPIRE`) | `1h` (`3600s`) | Fail-closed (`503` on error) rate-limit `POST /api/v1/sandbox` (`10/hr/IP`). |
| `rl:sandbox:ingress:{endpoint_id}:{ip}` | Counter (Lua `INCR`+`EXPIRE`) | `1m` (`60s`) | Fail-open rate-limit sandbox ingress (`30 req/min/IP`), returns `429` + `Retry-After`. |
| `rl:ingress:ip:{endpoint_id}:{ip}` | Counter (Lua `INCR`+`EXPIRE`) | `1m` (`60s`) | Fail-open rate-limit non-sandbox ingress per IP (`120/min` default); before body read & DB write. |
| `rl:ingress:ep:{endpoint_id}` | Counter (Lua `INCR`+`EXPIRE`) | `1m` (`60s`) | Fail-open rate-limit non-sandbox ingress per endpoint (`600/min` default); before body read & DB write. |
| `rl:ingress:daily:{endpoint_id}:{YYYY-MM-DD}` | Counter (Lua `INCR`+`EXPIRE`) | `48h` (`172800s`) | Fail-open daily UTC storage cap per non-sandbox endpoint (`10000/day` default). |
| `rl:jobs:{endpoint_id}` | Counter (Lua `INCR`+`EXPIRE`) | `1m` (`60s`) | Fail-closed (`503` on error) rate-limit Chunk 6 job submissions (`30 req/min/endpoint`). |
| `rl:device:start:{ip}` | Counter (Lua `INCR`+`EXPIRE`) | `1h` (`3600s`) | Fail-closed rate-limit `POST /api/v1/auth/device/start` (`20/hr/IP` default). |
| `rl:device:poll:ip:{ip}` | Counter (Lua `INCR`+`EXPIRE`) | `1m` (`60s`) | Fail-closed per-IP cap on `POST /api/v1/auth/device/poll` (`60/min/IP` default). |
| `rl:device:poll:code:{sha256_hex}` | Counter (Lua `INCR`+`EXPIRE`) | `3s` | Fail-closed per-code cadence enforcing `interval_sec: 5` (returns RFC 8628 `400 slow_down`). |
| `rl:device:approve:{user_id}` | Counter (Lua `INCR`+`EXPIRE`) | `1m` (`60s`) | Fail-closed per-user cap on `/device/approve` and `/device/deny` (`10/min` default). |
| `rl:device:approve:fail:{user_id}` | Counter (Lua `GET`/`TTL`+`INCR`) | `300s` default | Fail-closed invalid-code lockout (`>= 5` failures blocks even valid codes with `429` via `PeekableLimiter.Check`). |
| `sse:endpoint:{endpoint_id}` | Pub/Sub Channel | N/A | Live `EventSummary` JSON frames fanned out to `GET /api/v1/endpoints/:id/stream` (canonical `ep.ID`). |
| `tunnel:online:{endpoint_id}` | String (`<instanceID>:<connID>`) | `45s` (refreshed on pong) | Monotonic Lua `SetOnline` (`tonumber(connID)` on same instance, overwrite across instances) & Lua compare-and-delete `SetOffline`. |
| `buffer:{endpoint_id}` | List (`event_id` FIFO) | `EVENT_RETENTION_DAYS` (`7d` default) | Offline webhook buffer capped at `BUFFER_MAX_EVENTS` (`500`, Lua `RPUSH` + `LTRIM -500 -1` + `EXPIRE`); `LPOP` on drain, Lua `LPUSH` + `LTRIM 0 499` on mid-drain re-queue. |
| `queue:jobs:ready` | List (`JobEnvelope` JSON) | Persistent | Immediate local job queue (`RPUSH` / `BLPOP`) when `DISPATCHER=redis`. |
| `queue:jobs:delayed` | ZSET (score = `runAt.UnixMilli()`) | Persistent | Delayed job queue atomically promoted to `queue:jobs:ready` every `1s` via Lua. |
| `idem:replay:{job_id}:{event_id}` | String (`processing`\|`done`) | `24h` | Per-event idempotency key for scheduled & bulk replays. |
| `idem:burst:{job_id}` | String (`processing`\|`done`) | `1h` | Job-level burst idempotency state (atomic Lua claim). |
| `lock:burst:{endpoint_id}` | String (`<job_id>`) | `120s` | Per-endpoint single-active-burst lock (Lua re-entrant for same `job_id`, compare-and-delete release). |
| `job:result:{job_id}` | String (`JobRecord` JSON) | `max(1h, delay+1h)` → `1h` | Owner-scoped job status & aggregate summary read by `GET /api/v1/jobs/:job_id`. |
