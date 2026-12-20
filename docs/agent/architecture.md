# Architecture & Monorepo Layout (Chunks 0–7)

## Directory Layout
- `go.work`, `docker-compose.yml`, `docker-compose.prod.yml`, `deploy/Caddyfile`, `deploy/Caddyfile.split-origin`, `.env.prod.example`, `.github/workflows/{ci,publish}.yml`, `Makefile`, `migrations/{0001_init,0002_hmac_enforce}.sql`, `scripts/smoke-security.sh`.
- `services/server/` (`module github.com/hooktap/hooktap/services/server`, Gin `v1.12.0`, `coder/websocket v1.8.14`, `pgx/v5`, `go-redis/v9`):
  - `cmd/server/main.go` — Wires `crypto.Cipher`, `db.Repository`, `tunnel.{RedisPresenceStore,RedisBufferStore,Hub,Drainer}`, `dispatcher`, `jobs.{RedisStateStore,Executor,Handler,Worker}`, `auth.Handler`, `ingress.Handler`, `handler.{Health,Sandbox,Endpoints,Events,Replays,Jobs}`, `sse.StreamHandler`; shutdown order: `jobWorker.Shutdown` → `drainer.Shutdown` → `tunnelHub.Shutdown` → `srv.Shutdown`.
  - `internal/config/config.go` — `config.Load()` incl. `IngressPublicDomain` (derives `IngressBaseURL`, decouples `GitHubCallbackURL` onto `WebOrigin`), non-local default-secret guards + `AllowInsecureDefaultKeys`, `IngressRateLimit*`/`MaxEventsPerEndpointPerDay`, `StripeTimestampToleranceSec`, `Device*RateLimit*`/`DeviceApproveMaxFailures`/`DeviceApproveLockoutSec`, `DevLoginBypass`, `MaxBodyBytes`, `ForwardTimeoutMS`, `BufferMaxEvents`, `EventRetentionDays`, `Dispatcher`, `Scheduler*`, `ServerPublicURL`.
  - `internal/crypto/aes.go` — AES-256-GCM cipher, SHA-256 token hashing, `RandomTokenHex`.
  - `internal/db/` — `db.go`, `migrate.go`, `repo.go` (sandbox & events), `auth_repo.go`, `endpoints_repo.go`, `attempts_repo.go`, `retention_repo.go` (`DeleteExpiredEvents`, `DeleteExpiredSandboxEndpoints`, `GetEventsByIDsForEndpoint`).
  - `internal/auth/` — `store.go`, `middleware.go`, `oauth.go`, `device.go`, `auth_test.go`.
  - `internal/hmac/` — `hmac.go`, `hmac_test.go` (constant-time verify & re-sign for GitHub, Stripe, Razorpay, Generic).
  - `internal/ratelimit/` — `ratelimit.go`, `ratelimit_test.go` (shared `RateLimiter`, `PeekableLimiter`, atomic Lua `RedisRateLimiter`, `AllowOrDeny`/`CheckOrDeny` with fail-open/fail-closed policy & throttled error logging).
  - `internal/redaction/` — `redaction.go`, `redaction_test.go` (stdlib JSONPath redactor with `UseNumber()`, `SetEscapeHTML(false)`, depth-64 guard, path validator).
  - `internal/dispatcher/` — `dispatcher.go`, `redis.go`, `scheduler.go`, `memory.go`, `dispatcher_test.go` (`JobDispatcher` seam).
  - `internal/jobs/` — `security.go`, `idempotency.go`, `executor.go`, `handler.go`, `worker.go`, `jobs_test.go` (`/internal/jobs/*` webhooks, idempotency, burst lock, local Redis consumer).
  - `internal/ingress/` — `handler.go` (Host Guard when `INGRESS_PUBLIC_DOMAIN` set, raw capture, HMAC verify → JSONPath redaction for DB storage, unredacted live forward, forced safe browsing headers & active `Content-Type` neutralization, Redis offline buffering), `headers.go` (`StripHopByHopHeaders`, `SanitizeResponseHeaders`), `ratelimit.go`, `handler_test.go`, `fidelity_test.go`.
  - `internal/tunnel/` — `protocol.go`, `presence.go`, `buffer.go` (`RedisBufferStore`), `drainer.go` (`Drainer`), `hub.go` (`OriginPatternsFromURLs` + `InsecureSkipVerify: false`), `hub_test.go`, `hub_origin_test.go`, `drainer_test.go`.
  - `internal/sse/stream.go` — Redis Pub/Sub → Gin SSE (`15s` keepalives, enforces ownership on non-sandbox endpoints).
  - `internal/handler/` — `health.go`, `sandbox.go`, `endpoints.go` (validates `redact_json_paths`), `events.go`, `replays.go`, `jobs.go` (`schedule-replay`, `bulk-replay`, `burst`, `GET /jobs/:job_id`) + tests.
- `cli/hooktap/` (`module github.com/hooktap/hooktap/cli/hooktap`, `cobra v1.9.1`, `coder/websocket v1.8.14`):
  - `cmd/` — `root.go` (`--server` / `HOOKTAP_SERVER_URL`), `login.go`, `logout.go`, `connect.go`, `status.go`, `replay.go`.
  - `internal/config/config.go` — `~/.config/hooktap/config.json` (`0700`/`0600` atomic write).
  - `internal/client/` — `protocol.go`, `rest.go` (incl. `ReplayEvent`), `tunnel.go`, `tunnel_test.go`.
  - `internal/forwarder/` — `forwarder.go` (`DisableCompression: true`), `forwarder_test.go`.
- `apps/web/` — Next.js `16.5.2`, React `19.x`, TypeScript `5.8`, Tailwind CSS `4.x`, ESLint 9 (`eslint.config.mjs`, `eslint-config-next@16.5.2`), `output: "standalone"`:
  - `lib/` — `api.ts` (`resolveApiBaseUrl`, `resolvePublicURL`, `ApiError`, typed REST/SSE clients incl. `denyDeviceCode` & `hmac_enforce`), `hmac-enforce.ts`, `cli-install.ts`, `curl.ts`, `diff.ts` + Node 22 `*.test.mts` tests.
  - `app/` — `page.tsx` (Quick Capture Sandbox), `device/page.tsx` (anti-phishing CLI approval), `dashboard/page.tsx` (endpoints list + create modal with `HmacEnforceToggle`), `endpoints/[id]/page.tsx` (Full Web Inspector Workspace).
  - `components/` — `QuickCaptureSandbox.tsx`, `EventList.tsx`, `EventDetail.tsx` (with `HmacEnforceToggle`, sandbox unmask disabled), `HmacEnforceToggle.tsx`, `DeviceApprovalCard.tsx`, `CliInstallCard.tsx`, `DashboardCliSetup.tsx`, `CurlBox.tsx`, `DiffViewer.tsx`, `ResignModal.tsx`, `BurstModal.tsx`.

## Active Endpoints (Chunks 0–7)
- **Public:** `GET /api/v1/healthz`, `POST /api/v1/sandbox`, `ANY /in/:slug`, `ANY /in/:slug/*subpath` (+ wildcard subdomain), `GET /api/v1/auth/github/login`, `GET /api/v1/auth/github/callback`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/device/start`, `POST /api/v1/auth/device/poll`, test-only `POST /api/v1/auth/dev-login`.
- **CLI WebSocket Tunnel (Bearer CLI token + `OriginPatterns` check):** `GET /ws/tunnel?endpoint=<slug>`.
- **Browser Session Required (`RequireSession`):** `POST /api/v1/auth/device/approve`, `POST /api/v1/auth/device/deny`.
- **Authenticated (`RequireAuth` — session cookie OR CLI Bearer token):** `GET /api/v1/auth/me`, `GET/POST /api/v1/endpoints`, `GET/PATCH/DELETE /api/v1/endpoints/:id`, `POST /api/v1/events/:id/replay`, `POST /api/v1/events/:id/schedule-replay`, `POST /api/v1/endpoints/:id/bulk-replay`, `POST /api/v1/events/:id/burst`, `GET /api/v1/jobs/:job_id`.
- **Sandbox Public / Owner-Only Otherwise (`OptionalAuth`):** `GET /api/v1/endpoints/:id/stream`, `GET /api/v1/endpoints/:id/events`, `GET /api/v1/events/:id`, `GET /api/v1/events/:id/attempts`.
- **Internal Scheduler Webhooks (HMAC-SHA256 `SCHEDULER_WEBHOOK_SECRET`):** `POST /internal/jobs/replay`, `POST /internal/jobs/burst`, `POST /internal/jobs/retention`.

## Single-VM Production Topology (`docker-compose.prod.yml` + `deploy/Caddyfile*`)
- **Edge Proxy (`caddy:2-alpine`):** Publishes only `80:80` and `443:443`; mounts `${CADDYFILE:-./deploy/Caddyfile}:/etc/caddy/Caddyfile:ro`; terminates automatic Let's Encrypt TLS with persistent `caddy_data:/data` & `caddy_config:/config` volumes.
- **Single-Domain Mode (`deploy/Caddyfile`, default):** `{$HOOKTAP_DOMAIN}` routes `/api/*`, `/ws/*`, `/in/*` → `server:8080` (`flush_interval -1` for SSE, native WS upgrade, `X-Real-IP`, `?Referrer-Policy` preserving `no-referrer` on `/in/*`); all other paths → `web:3000`. `/internal/jobs/*` stays unexposed in default `DISPATCHER=redis` mode.
- **Split-Origin Mode (`deploy/Caddyfile.split-origin`, recommended):** `{$HOOKTAP_DOMAIN}` routes only `/api/*` and `/ws/*` → `server:8080` and `/*` → `web:3000` (no `/in/*`); `{$HOOKTAP_INGRESS_DOMAIN}` routes only `/in/*` → `server:8080` and responds `404` for everything else. Pairs with `INGRESS_PUBLIC_DOMAIN` server-side Host Guard.
- **Network & 1 GiB Tuning:** Private bridge subnet `172.28.0.0/24` locked to `TRUSTED_PROXIES=172.28.0.0/24`; zero host ports on `server`/`web`/`postgres`/`redis`; memory limits + Postgres (`shared_buffers=128MB`, `max_connections=50`), Redis (`--maxmemory 128mb --maxmemory-policy noeviction`), Go (`GOMEMLIMIT=160MiB`), Node (`--max-old-space-size=256`).
- **Prebuilt Images (`.github/workflows/publish.yml`):** Pushes `linux/amd64` `ghcr.io/burhaanashraf/hooktap-{server,web}` (`latest` + `sha-<7hex>`) on `main` pushes (`web` built with `NEXT_PUBLIC_API_URL=`).
