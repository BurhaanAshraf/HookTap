# Architecture & Monorepo Layout (Chunks 0–5)

## Directory Layout
- `go.work`, `docker-compose.yml`, `Makefile`, `migrations/0001_init.sql`.
- `services/server/` (`module github.com/hooktap/hooktap/services/server`, Gin `v1.12.0`, `coder/websocket v1.8.14`, `pgx/v5`, `go-redis/v9`):
  - `cmd/server/main.go` — Wires `crypto.Cipher`, `db.Repository`, `tunnel.{RedisPresenceStore,RedisBufferStore,Hub,Drainer}`, `auth.Handler`, `ingress.Handler`, `handler.{Health,Sandbox,Endpoints,Events,Replays}`, `sse.StreamHandler`; shutdown order: `drainer.Shutdown` → `tunnelHub.Shutdown` → `srv.Shutdown`.
  - `internal/config/config.go` — `config.Load()` including `GitHubCallbackURL`, `DevLoginBypass`, `MaxBodyBytes`, `ForwardTimeoutMS`, `BufferMaxEvents`, `EventRetentionDays`.
  - `internal/crypto/aes.go` — AES-256-GCM cipher, SHA-256 token hashing, `RandomTokenHex`.
  - `internal/db/` — `db.go`, `migrate.go`, `repo.go` (sandbox & events), `auth_repo.go`, `endpoints_repo.go`, `attempts_repo.go` (`InsertDeliveryAttempt`, `UpdateEventDeliveryState`, `ListDeliveryAttemptsByEvent`).
  - `internal/auth/` — `store.go`, `middleware.go`, `oauth.go`, `device.go`, `auth_test.go`.
  - `internal/hmac/` — `hmac.go`, `hmac_test.go` (constant-time verify & re-sign for GitHub, Stripe, Razorpay, Generic).
  - `internal/ingress/` — `handler.go` (raw capture, HMAC verification, live tunnel forwarding, Redis offline buffering), `headers.go`, `ratelimit.go`, `handler_test.go`.
  - `internal/tunnel/` — `protocol.go`, `presence.go`, `buffer.go` (`RedisBufferStore`), `drainer.go` (`Drainer`), `hub.go`, `hub_test.go`, `drainer_test.go`.
  - `internal/sse/stream.go` — Redis Pub/Sub → Gin SSE (`15s` keepalives, enforces ownership on non-sandbox endpoints).
  - `internal/handler/` — `health.go`, `sandbox.go`, `endpoints.go` (`tunnel_online`, `buffered_count`), `events.go` (`?hmac_verified=true|false`, `?unmask=true` + `Cache-Control: no-store`) + `events_test.go`, `replays.go` + `replays_test.go`.
- `cli/hooktap/` (`module github.com/hooktap/hooktap/cli/hooktap`, `cobra v1.9.1`, `coder/websocket v1.8.14`):
  - `cmd/` — `root.go` (`--server` / `HOOKTAP_SERVER_URL`), `login.go`, `logout.go`, `connect.go`, `status.go`, `replay.go`.
  - `internal/config/config.go` — `~/.config/hooktap/config.json` (`0700`/`0600` atomic write).
  - `internal/client/` — `protocol.go`, `rest.go` (incl. `ReplayEvent`), `tunnel.go`, `tunnel_test.go`.
  - `internal/forwarder/` — `forwarder.go` (`DisableCompression: true`), `forwarder_test.go`.
- `apps/web/` — Next.js `16.5.2`, React `19.x`, TypeScript `5.8`, Tailwind CSS `4.x`, ESLint 9 (`eslint.config.mjs`, `eslint-config-next@16.5.2`), `output: "standalone"`:
  - `lib/` — `api.ts` (`ApiError`, typed REST/SSE clients with `credentials: "include"`), `curl.ts` (POSIX-escaped cURL generator), `diff.ts` (bounded LCS line & header diff).
  - `app/` — `page.tsx` (Quick Capture Sandbox), `device/page.tsx` (CLI approval), `dashboard/page.tsx` (endpoints list with live `ONLINE`/`OFFLINE`, `buffered_count`, Inspector link), `endpoints/[id]/page.tsx` (Full Web Inspector Workspace: authenticated `EventSource` SSE, 10s visibility-aware status poll, `j`/`k`/`r`/`/` shortcuts).
  - `components/` — `QuickCaptureSandbox.tsx`, `EventList.tsx`, `EventDetail.tsx` (Request/Attempts & Diff/Settings tabs), `CurlBox.tsx`, `DiffViewer.tsx`, `ResignModal.tsx`, `BurstModal.tsx`.

## Active Endpoints (Chunks 0–5)
- **Public:** `GET /api/v1/healthz`, `POST /api/v1/sandbox`, `ANY /in/:slug`, `ANY /in/:slug/*subpath` (+ wildcard subdomain), `GET /api/v1/auth/github/login`, `GET /api/v1/auth/github/callback`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/device/start`, `POST /api/v1/auth/device/poll`, test-only `POST /api/v1/auth/dev-login`.
- **CLI WebSocket Tunnel (Bearer CLI token):** `GET /ws/tunnel?endpoint=<slug>`.
- **Browser Session Required (`RequireSession`):** `POST /api/v1/auth/device/approve`.
- **Authenticated (`RequireAuth` — session cookie OR CLI Bearer token):** `GET /api/v1/auth/me`, `GET/POST /api/v1/endpoints`, `GET/PATCH/DELETE /api/v1/endpoints/:id`, `POST /api/v1/events/:id/replay`.
- **Sandbox Public / Owner-Only Otherwise (`OptionalAuth`):** `GET /api/v1/endpoints/:id/stream`, `GET /api/v1/endpoints/:id/events`, `GET /api/v1/events/:id`, `GET /api/v1/events/:id/attempts`.
