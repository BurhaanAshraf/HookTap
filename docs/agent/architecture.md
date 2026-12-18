# Architecture & Monorepo Layout (Chunks 0–3)

## Directory Layout
- `go.work`, `docker-compose.yml`, `Makefile`, `migrations/0001_init.sql`.
- `services/server/` (`module github.com/hooktap/hooktap/services/server`, Gin `v1.12.0`, `coder/websocket v1.8.14`, `pgx/v5`, `go-redis/v9`):
  - `cmd/server/main.go` — Wires `crypto.Cipher`, `db.Repository`, `tunnel.Hub` (+ `RedisPresenceStore`), `auth.Handler`, `ingress.Handler`, `handler.{Health,Sandbox,Endpoints,Events}`, `sse.StreamHandler`; calls `tunnelHub.Shutdown` before `srv.Shutdown`.
  - `internal/config/config.go` — `config.Load()` including `GitHubCallbackURL`, `DevLoginBypass`, `MaxBodyBytes`, `ForwardTimeoutMS`.
  - `internal/crypto/aes.go` — AES-256-GCM cipher, SHA-256 token hashing, `RandomTokenHex`.
  - `internal/db/` — `db.go`, `migrate.go`, `repo.go` (sandbox & events), `auth_repo.go` (users, sessions, CLI tokens, device codes), `endpoints_repo.go` (user endpoint CRUD), `attempts_repo.go` (`InsertDeliveryAttempt`, `UpdateEventDeliveryState`).
  - `internal/auth/` — `store.go` (`Store`, `GitHubClient`), `middleware.go` (`RequireAuth`, `RequireSession`, `OptionalAuth`), `oauth.go`, `device.go`, `auth_test.go`.
  - `internal/ingress/` — `handler.go` (capture + live tunnel forwarding for non-sandbox endpoints), `headers.go`, `ratelimit.go`, `handler_test.go`.
  - `internal/tunnel/` — `protocol.go`, `presence.go` (Redis `tunnel:online:*`), `hub.go` (`ServeWS`, `Forward`, heartbeats, superseding, `Shutdown`), `hub_test.go`.
  - `internal/sse/stream.go` — Redis Pub/Sub → Gin SSE (`15s` keepalives, enforces ownership on non-sandbox endpoints).
  - `internal/handler/` — `health.go`, `sandbox.go`, `endpoints.go` (includes live `tunnel_online`), `events.go`.
- `cli/hooktap/` (`module github.com/hooktap/hooktap/cli/hooktap`, `cobra v1.9.1`, `coder/websocket v1.8.14`):
  - `cmd/` — `root.go` (`--server` / `HOOKTAP_SERVER_URL`), `login.go`, `logout.go`, `connect.go`, `status.go`.
  - `internal/config/config.go` — `~/.config/hooktap/config.json` (`0700`/`0600` atomic write, `HOOKTAP_CONFIG`/`XDG_CONFIG_HOME`).
  - `internal/client/` — `protocol.go`, `rest.go`, `tunnel.go` (16-worker multiplexed WS client + backoff), `tunnel_test.go`.
  - `internal/forwarder/` — `forwarder.go` (raw-byte localhost HTTP forwarder, `DisableCompression: true`), `forwarder_test.go`.
- `apps/web/` — Next.js `16.5.2`, React `19.x`, TypeScript `5.8`, Tailwind CSS `4.x`, `output: "standalone"`:
  - `lib/api.ts` — Typed REST & SSE clients (`credentials: "include"`).
  - `app/page.tsx` + `components/QuickCaptureSandbox.tsx` — Zero-login sandbox + nav to `/device` and `/dashboard`.
  - `app/device/page.tsx` — CLI Device Code approval page (`?code=XXXX-YYYY` prefill + GitHub login return).
  - `app/dashboard/page.tsx` — Authenticated endpoints list, create modal, delete action.

## Active Endpoints (Chunks 0–3)
- **Public:** `GET /api/v1/healthz`, `POST /api/v1/sandbox`, `ANY /in/:slug`, `ANY /in/:slug/*subpath` (+ wildcard subdomain), `GET /api/v1/auth/github/login`, `GET /api/v1/auth/github/callback`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/device/start`, `POST /api/v1/auth/device/poll`, test-only `POST /api/v1/auth/dev-login`.
- **CLI WebSocket Tunnel (Bearer CLI token):** `GET /ws/tunnel?endpoint=<slug>`.
- **Browser Session Required (`RequireSession`):** `POST /api/v1/auth/device/approve`.
- **Authenticated (`RequireAuth` — session cookie OR CLI Bearer token):** `GET /api/v1/auth/me`, `GET/POST /api/v1/endpoints`, `GET/PATCH/DELETE /api/v1/endpoints/:id`.
- **Sandbox Public / Owner-Only Otherwise (`OptionalAuth`):** `GET /api/v1/endpoints/:id/stream`, `GET /api/v1/endpoints/:id/events`, `GET /api/v1/events/:id`.
