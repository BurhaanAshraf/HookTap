# Architecture & Monorepo Layout (Chunk 0)

## Directory Layout
- `go.work` — Go workspace uniting `./services/server` and `./cli/hooktap` (enables root-level `go test ./services/server/...`).
- `docker-compose.yml` — Services: `postgres`, `redis`, `server`, `web` + named volume `pgdata`.
- `Makefile` — Targets: `up`, `down`, `logs`, `migrate`, `test-crypto`, `build-cli`.
- `.env.example` / `.env` (gitignored) — Runtime & host port config.
- `migrations/0001_init.sql` — Initial 7-table schema.
- `services/server/` — Go edge server (`module github.com/hooktap/hooktap/services/server`, Gin `v1.12.0`, `pgx/v5`, `go-redis/v9`).
  - `cmd/server/main.go` — Entrypoint: loads config, validates AES key, connects Postgres, runs migrations, connects Redis, mounts Gin routes, handles graceful shutdown (`SIGINT`/`SIGTERM`, 10s timeout).
  - `internal/config/config.go` — `config.Load() (*Config, error)` reading all SPEC env vars with dev defaults.
  - `internal/crypto/aes.go` — AES-256-GCM cipher & SHA-256 token hashing.
  - `internal/db/db.go`, `migrate.go` — `pgxpool` connection + SQL migration runner.
  - `internal/handler/health.go` — `GET /api/v1/healthz` handler.
  - `Dockerfile` — Multi-stage (`golang:1.27.5-alpine` → `alpine:3.21`), copies binary to `/app/hooktap-server` and `migrations/` to `/app/migrations`.
- `cli/hooktap/` — Go CLI (`module github.com/hooktap/hooktap/cli/hooktap`, `cobra v1.9.1`).
  - `main.go`, `cmd/root.go` — Root command (`hooktap --version` → `0.1.0-dev`).
- `apps/web/` — Next.js `16.5.2`, React `19.x`, TypeScript `5.8`, Tailwind CSS `4.x` (`@tailwindcss/postcss`), `output: "standalone"`.
  - `app/layout.tsx`, `app/page.tsx`, `app/globals.css` — Landing shell.
  - `Dockerfile` — Multi-stage (`node:22-alpine`), runs `node server.js` on `:3000`.

## Services & Ports
| Service | Image / Build | Container Port | Default Host Port | Local `.env` Override | Healthcheck |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `postgres` | `postgres:17-alpine` | `5432` | `${POSTGRES_HOST_PORT:-5432}` | `5433` | `pg_isready -U postgres -d hooktap` |
| `redis` | `redis:7.4-alpine` | `6379` | `${REDIS_HOST_PORT:-6379}` | `6380` | `redis-cli ping` |
| `server` | `services/server/Dockerfile` | `8080` | `${SERVER_HOST_PORT:-8080}` | `8081` | `wget -qO- http://127.0.0.1:8080/api/v1/healthz` |
| `web` | `apps/web/Dockerfile` | `3000` | `${WEB_HOST_PORT:-3000}` | `3000` | `wget -qO- http://127.0.0.1:3000` |

## Active Endpoints (Chunk 0)
- `GET /api/v1/healthz` → Pings Postgres + Redis (3s timeout). Returns `200 {"status":"ok","postgres":"ok","redis":"ok"}` or `503 {"status":"degraded",...}`.
