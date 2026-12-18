# Gotchas & Engineering Invariants

## Host Port Conflicts on This Machine
- Ports `5432` (local Postgres), `6379` (local Redis), and `8080` (Docker container `job-scheduler-callback-1`) are already bound on this host.
- `docker-compose.yml` keeps SPEC defaults (`5432`, `6379`, `8080`, `3000`) via `${*_HOST_PORT:-...}` while local `.env` overrides them to `5433`, `6380`, `8081`, `3000`.
- **Invariant:** Inside Docker, services communicate on container ports (`postgres:5432`, `redis:6379`, `server:8080`, `web:3000`). Only host-side `curl`/`psql`/browser use `8081`/`5433` on this machine.

## Next.js `NEXT_PUBLIC_API_URL` Must Be a Docker Build Arg
- Next.js inlines `NEXT_PUBLIC_*` env vars into the client JS bundle during `next build`, not at container runtime.
- `docker-compose.yml` passes `NEXT_PUBLIC_API_URL` under `web.build.args` and `apps/web/Dockerfile` declares `ARG NEXT_PUBLIC_API_URL` in the `builder` stage. Changing `NEXT_PUBLIC_API_URL` requires rebuilding `web`.

## Binary `raw_body` Search Safety in PostgreSQL
- `events.raw_body` stores arbitrary binary bytes (not guaranteed valid UTF-8).
- `db.ListEvents` uses `convert_from(raw_body, 'LATIN1') ILIKE $N` (guarded by `octet_length(raw_body) <= 65536`) instead of `convert_from(raw_body, 'UTF8')` so `q=` searches never crash on non-UTF-8 binary webhook payloads.

## SSE Subscription Race Guard
- `sse.StreamHandler.Stream` calls `pubsub.Receive(ctx)` before writing `: connected\n\n` so Redis has confirmed the `SUBSCRIBE` before clients consider the stream live.

## `coder/websocket` Invariants (Chunk 3)
- **32 KiB default read limit:** `coder/websocket` defaults `SetReadLimit` to `32768` bytes. Both server (`Hub.ServeWS`) and CLI (`TunnelClient`) MUST call `conn.SetReadLimit(MaxWireFrameBytes(maxBodyBytes))` immediately after `Accept`/`Dial` or payloads `> ~24 KiB` fail with `StatusMessageTooBig (1009)`.
- **Send Close code BEFORE canceling `Read` context:** Canceling a context passed to `coder/websocket` `Conn.Read` aborts the connection immediately, losing custom close codes (`4001`/`1001`/`1000`). Always call `conn.Close(code, reason)` BEFORE `tc.cancel()`.
- **Dead-peer teardown (`CloseNow`):** On ping timeout or write error, never call `conn.Close(1001, ...)` (it blocks up to 5s waiting for a close-ack from a dead peer). Call `conn.CloseNow()` to evict zombies immediately.
- **Shutdown ordering:** `http.Server.Shutdown` does not close hijacked WebSocket connections and background jobs depend on live tunnels; `main.go` MUST shut down in order: `jobWorker.Shutdown` → `drainer.Shutdown` → `tunnelHub.Shutdown` → `srv.Shutdown`.

## Chunk 6 Redaction & Job Lifecycle Invariants
- **JSON redaction fidelity:** `internal/redaction` MUST decode with `UseNumber()` and re-encode with `json.Encoder.SetEscapeHTML(false)` (trimming trailing `\n`), and run strictly *after* `htmac.Verify` so `hmac_verified` reflects the authentic payload while `&`/`<`/`>` and 64-bit IDs remain uncorrupted.
- **Burst lock & final status on cancel:** `POST /api/v1/events/:id/burst` pre-acquires `lock:burst:{endpoint_id}` with value `job_id` (released immediately if `Dispatch` fails); `ExecuteBurst` uses a re-entrant Lua lock check (`cur == job_id`) and runs both `defer` compare-and-delete lock release and final `job:result:{job_id}` writes under `context.WithoutCancel(ctx)` + `2s` timeout.
- **Delayed job status TTL:** `POST /api/v1/events/:id/schedule-replay` sets initial `job:result:{job_id}` TTL to `max(1h, delay_sec + 1h)` so long delays (up to `86400s`) do not expire before execution; `Executor` refreshes TTL to `1h` on `running`/`completed`/`failed`.

## Go Workspace (`go.work`), Toolchain & Migration Idempotency
- Keep `go.work` at repo root so `go test ./services/server/...` works from root.
- Keep `go 1.27.1` in `go.mod`/`go.work` (host is `1.27.1`, Docker builder is `1.27.5`).
- Never edit `0001_init.sql` once applied to a volume; add new numbered `*.sql` files.
- Keep `output: "standalone"` and `HOSTNAME=0.0.0.0` in `apps/web/Dockerfile`.
