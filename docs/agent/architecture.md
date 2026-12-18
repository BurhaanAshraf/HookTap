# Architecture & Monorepo Layout (Chunks 0–1)

## Directory Layout
- `go.work` — Go workspace uniting `./services/server` and `./cli/hooktap`.
- `docker-compose.yml` — Services: `postgres`, `redis`, `server`, `web` + named volume `pgdata`. Passes `NEXT_PUBLIC_API_URL` as build arg to `web`.
- `Makefile` — Targets: `up`, `down`, `logs`, `migrate`, `test-crypto`, `build-cli`.
- `migrations/0001_init.sql` — Initial 7-table schema.
- `services/server/` (`module github.com/hooktap/hooktap/services/server`, Gin `v1.12.0`, `pgx/v5`, `go-redis/v9`):
  - `cmd/server/main.go` — Entrypoint, CORS, wildcard subdomain middleware, route wiring, graceful shutdown.
  - `internal/config/config.go` — `config.Load() (*Config, error)`.
  - `internal/crypto/aes.go` — AES-256-GCM cipher, SHA-256 token hashing, `RandomTokenHex`.
  - `internal/db/` — `db.go` (`pgxpool`), `migrate.go` (auto-migrator), `repo.go` (`Repository` for endpoints & events).
  - `internal/ingress/` — `handler.go` (L7 ingress + `WildcardSubdomainMiddleware`), `headers.go` (`StripHopByHopHeaders`), `ratelimit.go` (`RedisRateLimiter`).
  - `internal/sse/stream.go` — Redis Pub/Sub → Gin SSE (`15s` keepalive comments).
  - `internal/handler/` — `health.go`, `sandbox.go`, `events.go`.
- `cli/hooktap/` — Go CLI (`cobra v1.9.1`), `hooktap --version` → `0.1.0-dev`.
- `apps/web/` — Next.js `16.5.2`, React `19.x`, TypeScript `5.8`, Tailwind CSS `4.x`, `output: "standalone"`:
  - `lib/api.ts` — Typed REST & SSE helpers (`createSandbox`, `listEndpointEvents`, `getEventDetail`, `getStreamURL`).
  - `components/QuickCaptureSandbox.tsx` — Zero-login sandbox UI (1-click create, copyable cURL, live EventSource stream, split-pane inspector with masked header badges).
  - `app/page.tsx` — Landing page mounting `QuickCaptureSandbox`.

## Services & Ports
| Service | Image / Build | Container Port | Default Host Port | Local `.env` Override |
| :--- | :--- | :---: | :---: | :---: |
| `postgres` | `postgres:17-alpine` | `5432` | `${POSTGRES_HOST_PORT:-5432}` | `5433` |
| `redis` | `redis:7.4-alpine` | `6379` | `${REDIS_HOST_PORT:-6379}` | `6380` |
| `server` | `services/server/Dockerfile` | `8080` | `${SERVER_HOST_PORT:-8080}` | `8081` |
| `web` | `apps/web/Dockerfile` | `3000` | `${WEB_HOST_PORT:-3000}` | `3000` |

## Active Endpoints (Chunks 0–1)
- `GET /api/v1/healthz` — Pings Postgres + Redis (`200` ok / `503` degraded).
- `POST /api/v1/sandbox` — Creates 24h anonymous sandbox (`10/hr/IP` rate limit) → `201`.
- `ANY /in/:slug`, `ANY /in/:slug/*subpath` (+ `<slug>.<WILDCARD_INGRESS_DOMAIN>`) — Captures exact raw bytes, persists event, publishes to SSE, returns `200` + `X-HookTap-Event-Id`.
- `GET /api/v1/endpoints/:id/stream` — SSE stream (`event: webhook`) with `15s` keepalives.
- `GET /api/v1/endpoints/:id/events` — Paginated event summaries (`method`, `delivery_state`, `q`, `limit`, `offset`).
- `GET /api/v1/events/:id` — Full event detail with `masked_headers` replaced by `["[MASKED]"]` for display.
