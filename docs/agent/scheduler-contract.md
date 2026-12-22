# Scheduler Contract & Job Execution (Chunk 6)

## `JobDispatcher` Seam (`services/server/internal/dispatcher/`)
- **Interface (`dispatcher.go`):**
  - `Dispatch(ctx context.Context, req JobRequest) (*DispatchResult, error)`
  - `Mode() string` (`"redis"` | `"scheduler"`)
  - `QueueConsumer` (local mode): `PromoteDue(ctx, now, limit) (int, error)`, `PopReady(ctx, timeout) (*JobEnvelope, bool, error)`.
- **Job Types:** `"replay"`, `"burst"`, `"retention"`.
- **Environment Variables & Fallback (`NewFromConfig` + `config.Load`):**
  - `DISPATCHER=redis` (default): Uses `RedisDispatcher` + in-process `jobs.Worker`.
  - `DISPATCHER=scheduler`: Submits to `${SCHEDULER_API_URL}/v1/jobs` targeting `${SERVER_PUBLIC_URL}/internal/jobs/<type>` with `Authorization: Bearer ${SCHEDULER_API_KEY}`.
  - **Missing config handling:** In `APP_ENV=production`, fails fast on startup if `SCHEDULER_API_URL`, `SCHEDULER_API_KEY`, or `SERVER_PUBLIC_URL` is missing (or if `SCHEDULER_WEBHOOK_SECRET` is empty / `"dev-webhook-secret"`). In `development`/`test`, logs a warning and falls back to `RedisDispatcher` + `jobs.Worker`.
  - `/internal/jobs/*` routes are **always** mounted and HMAC-protected in both modes.

## External Scheduler REST Submission (`dispatcher/scheduler.go`)
- **Request:** `POST ${SCHEDULER_API_URL}/v1/jobs`
  - Headers: `Authorization: Bearer ${SCHEDULER_API_KEY}`, `Content-Type: application/json`, `Idempotency-Key: <req.IdempotencyKey>` (scheduler reads JSON `idempotency_key`; header is harmless).
  - **Strict 6-field JSON body** (matches Job-Scheduler `CreateJobRequest` decoded with `DisallowUnknownFields()`):
    `{ type, payload, run_at, max_attempts: 4, idempotency_key, callback_url: "${SERVER_PUBLIC_URL}/internal/jobs/<type>" }`.
    - Top-level `job_id`, `method`, and `max_retries` MUST NOT be sent (`max_attempts: 4` = 1 initial attempt + 3 retries).
    - HookTap's `job_id` is embedded inside the nested `payload` JSON (`ReplayJobPayload.JobID` / `BurstJobPayload.JobID`) and delivered verbatim as the callback body.
    - `run_at` is RFC3339 UTC (`> now` → delayed ZSET; `<= now` → immediate ready stream).
- **Responses:** `201 Created` (new) or `200 OK` (idempotent replay) returning `{"id": "<scheduler_job_uuid>"}` → stored in `DispatchResult.ExternalJobID`. Non-retryable `4xx` (incl. `409 IDEMPOTENCY_KEY_CONFLICT`) returns `ErrSchedulerRejected`.
- **Timeouts:** `http.Client{Timeout: 10s}`, `Transport{DialContext: 5s, TLSHandshakeTimeout: 5s, ResponseHeaderTimeout: 8s, MaxIdleConnsPerHost: 16}`.
- **Retries:** Up to `3` attempts (`1` initial + `2` retries, jittered `200ms`/`600ms` backoff ±20%) strictly on transport errors, `429`, or `5xx`. Never retries other `4xx` or canceled contexts.

## Local Redis Queue & Worker (`dispatcher/redis.go`, `jobs/worker.go`)
- Immediate jobs (`RunAt <= now`): `RPUSH queue:jobs:ready <envelopeJSON>`.
- Delayed jobs (`RunAt > now`): `ZADD queue:jobs:delayed <runAt.UnixMilli()> <envelopeJSON>`.
- `PromoteDue`: Atomic Lua script (`ZRANGEBYSCORE` `-inf..nowMs` `LIMIT 0 100` → `ZREM` + `RPUSH queue:jobs:ready`), polled every `1s`.
- `jobs.Worker`: Global concurrency semaphore (`MaxConcurrentJobs = 8`), `BLPOP queue:jobs:ready 1s`, periodic retention ticker (`15m`). Shutdown order in `main.go`: `internalJobsHandler.Shutdown` → `jobWorker.Shutdown` → `drainer.Shutdown` → `tunnelHub.Shutdown` → `srv.Shutdown`.

## Internal Webhook Security & Callback Semantics (`/internal/jobs/*`, `jobs/security.go`, `jobs/handler.go`)
- Routes: `POST /internal/jobs/replay`, `POST /internal/jobs/burst`, `POST /internal/jobs/retention`.
- **Per-API-Key Outbound Signing (Job-Scheduler Worker):**
  - Workers resolve the job's owning `api_key_id`, decrypt its AES-256-GCM signing secret (failing closed if key is revoked or decryption fails), and send a fresh `X-Scheduler-Timestamp` + `X-Scheduler-Signature` per attempt over the exact wire payload bytes.
- **Middleware (`VerifyWebhookMiddleware`):**
  - Body capped at `1 MiB` (`io.LimitReader`, returns `413` if exceeded); read once and stored in Gin context (`RawBodyFromContext`) — handlers unmarshal from verified raw bytes, never `r.Body`.
  - `X-Scheduler-Timestamp`: ASCII-digit positive base-10 Unix seconds; rejects `|now() - ts| > 5m` (past or future) via overflow-safe bounds check with `401`.
  - `X-Scheduler-Signature`: `sha256=<hex(HMAC-SHA256(SCHEDULER_WEBHOOK_SECRET, ts + "." + raw_body))>` verified via `hmac.Equal`. Fails closed (`401`) if secret is empty.
- **Async Callback Semantics (`jobs/handler.go` — Avoiding 10s Callback Timeout):**
  - Job-Scheduler enforces a `10s` callback timeout and treats any `2xx` (`200..299`, including `202 Accepted`) as delivery success.
  - Fast executions (`<= syncWait`, default `5s`) return `200 OK` with the completed summary (or early `404`/`409`/`500`).
  - Long-running bursts / bulk replays (`> syncWait`) return `202 Accepted { "job_id": "<job_id>", "status": "running" }` while detached server-lifecycle execution (bounded by `jobTimeout`, default `10m`) finishes in the background, heartbeats `lock:burst:{endpoint_id}` every `40s` (`BurstLockTTL/3`), updates `job:result:{job_id}`, and sets `idem:burst:{job_id} = "done"` only on normal completion (never on context cancellation). Client disconnects before `syncWait` return cleanly without aborting background work. During graceful `Handler.Shutdown`, new callbacks receive retryable `503 Service Unavailable`.

## Idempotency, Concurrency Caps & Job Status (`jobs/idempotency.go`, `jobs/executor.go`, `handler/jobs.go`)
- **Public APIs (`RequireAuth`, owner-scoped, non-sandbox, `rl:jobs:{endpoint_id}` `30/min`):**
  - `POST /api/v1/events/:id/schedule-replay` (`{ delay_sec }` `1..86400`, allowed offline) → `202`. Initial `job:result:{job_id}` TTL = `max(1h, delay_sec + 1h)`; refreshed to `1h` on `running`/`completed`/`failed`.
  - `POST /api/v1/endpoints/:id/bulk-replay` (`{ event_ids }` `1..50`, ownership verified under `:id`, preflight `409 TUNNEL_OFFLINE`) → `202`. Internal concurrency = `5`.
  - `POST /api/v1/events/:id/burst` (`{ count }` `1..100`, `{ concurrency }` `1..20`, preflight `409 TUNNEL_OFFLINE`, pre-acquires `lock:burst:{endpoint_id}` or `409 BURST_ALREADY_RUNNING`, immediately released if `Dispatch` fails) → `202`.
  - `GET /api/v1/jobs/:job_id` → owner-scoped status & aggregate summary (`404` for non-owners or expired records; dispatch failures store sanitized error string).
- **Idempotency & Locks:**
  - Replay events: `idem:replay:{job_id}:{event_id}` (`SET NX EX 86400`, `24h`). Workers check `ctx.Err() != nil` before claiming so canceled runs never poison unattempted events `"done"`. Duplicate callback skips events (`skipped_duplicate++`) and returns `200` without overwriting an already-completed `job:result:{job_id}` summary.
  - Burst jobs: `idem:burst:{job_id}` (`1h` Lua state machine). Duplicate callback while in-flight returns `200 { job_id, status: "running", duplicate: true }`; after completion returns `200 { job_id, status: "completed", duplicate: true, summary }`. Retryable lock conflict (`ErrBurstAlreadyRunning`) or context cancellation releases `idem:burst:{job_id}` so a subsequent retry can execute cleanly (never poisoned as `"done"`).
  - Per-endpoint burst lock: `lock:burst:{endpoint_id}` (`120s` TTL, heartbeated every `40s` while running via re-entrant `AcquireBurstLock`, stopped & joined before release). Lua acquire allows same `job_id` re-entry (pre-acquired at API layer); early `GetEventByID`/sandbox/`EndpointID`-mismatch errors release pre-acquired lock immediately; `defer` compare-and-delete release and final `job:result:{job_id}` persistence run under `context.WithoutCancel(ctx)` + `2s` timeout.
- **Attempts & Delivery State:**
  - Scheduled & bulk replays record `delivery_attempts.trigger_type = 'scheduled_replay'` (inserting `status = 'tunnel_offline'` if offline at execution time); bursts record `'burst_test'`.
  - Neither mutates `events.delivery_state`. Mid-run `ErrTunnelOffline` halts remaining batch/burst dispatches via shared `disconnected atomic.Bool`.
