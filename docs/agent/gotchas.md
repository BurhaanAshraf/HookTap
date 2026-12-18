# Gotchas & Engineering Invariants

## Host Port Conflicts on This Machine
- Ports `5432` (local Postgres), `6379` (local Redis), and `8080` (Docker container `job-scheduler-callback-1`) are already bound on this host.
- `docker-compose.yml` keeps SPEC defaults (`5432`, `6379`, `8080`, `3000`) via `${*_HOST_PORT:-...}` while local `.env` overrides them to `5433`, `6380`, `8081`, `3000`.
- **Invariant:** Inside the Docker network, services still talk on container ports (`postgres:5432`, `redis:6379`, `server:8080`, `web:3000`). Only host-side `curl` / `psql` commands use `8081` / `5433` on this machine.

## Go Workspace (`go.work`) & Toolchain Version
- Repo root `go.work` registers `./services/server` and `./cli/hooktap`. **Do not delete `go.work`** — without it, root-level commands like `go test ./services/server/internal/crypto/...` fail because `go.mod` lives inside each subdirectory.
- Host has `go1.27.1` while Docker builds with `golang:1.27.5-alpine`. Keeping `go 1.27.1` in `go.mod` / `go.work` lets both host `go test`/`go build` and the Docker `1.27.5` builder succeed without forcing a toolchain download on the host.

## Migration Idempotency
- `migrations/0001_init.sql` uses `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS`, and `db.RunMigrations` tracks applied files in `schema_migrations`. Both automatic startup migration and manual `make migrate` are safe to re-run.
- When adding future migrations (`0002_*.sql`, etc.), never edit `0001_init.sql` after it has been applied to an existing volume; add a new numbered `.sql` file instead.

## Next.js Standalone Docker Build
- `apps/web/next.config.ts` sets `output: "standalone"` so `apps/web/Dockerfile` copies `.next/standalone` and `.next/static` and runs `node server.js` on `0.0.0.0:3000`. Keep `HOSTNAME=0.0.0.0` in the runner stage or container healthchecks / host port forwarding will fail.
