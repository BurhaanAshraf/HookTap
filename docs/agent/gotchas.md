# Gotchas & Engineering Invariants

## Host Port Conflicts on This Machine
- Ports `5432` (local Postgres), `6379` (local Redis), and `8080` (Docker container `job-scheduler-callback-1`) are already bound on this host.
- `docker-compose.yml` keeps SPEC defaults (`5432`, `6379`, `8080`, `3000`) via `${*_HOST_PORT:-...}` while local `.env` overrides them to `5433`, `6380`, `8081`, `3000`.
- **Invariant:** Inside Docker, services communicate on container ports (`postgres:5432`, `redis:6379`, `server:8080`, `web:3000`). Only host-side `curl`/`psql`/browser use `8081`/`5433` on this machine.

## Next.js `NEXT_PUBLIC_API_URL` Must Be a Docker Build Arg
- Next.js inlines `NEXT_PUBLIC_*` env vars into the client JS bundle during `next build`, not at container runtime.
- `docker-compose.yml` passes `NEXT_PUBLIC_API_URL` under `web.build.args` and `apps/web/Dockerfile` declares `ARG NEXT_PUBLIC_API_URL` in the `builder` stage. Changing `NEXT_PUBLIC_API_URL` requires rebuilding `web`.

## Binary `raw_body` Search Safety in PostgreSQL
- `events.raw_body` stores arbitrary binary bytes (including `\x00` NUL bytes and non-UTF-8).
- PostgreSQL UTF-8 `TEXT` forbids `0x00` and has no `replace(bytea, bytea, bytea)` overload. `db.ListEvents` (`<= 65536` bytes) uses a fast path (`position(decode('00', 'hex') IN raw_body) = 0` → `convert_from(raw_body, 'LATIN1')`) and otherwise strips `'00'` byte pairs from `encode(raw_body, 'hex')` before decoding & converting, so `?q=` searches never crash with `SQLSTATE 22021`.
- Handlers (`events.go`, `replays.go`) treat `\x00`-containing payloads as `is_binary: true` (`!utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0`).

## SSE Subscription & Shutdown Guards
- `sse.StreamHandler.Stream` subscribes to canonical lowercase `ChannelForEndpoint(ep.ID)` (not raw URL param), calls `pubsub.Receive(ctx)` before writing `: connected\n\n`, and selects on `<-h.shutdownCh`.
- `main.go` MUST call `sseHandler.Shutdown()` before `srv.Shutdown(shutdownCtx)` or active browser SSE streams block shutdown for the full 10s timeout.

## `coder/websocket` Invariants (Chunk 3)
- **32 KiB default read limit:** `coder/websocket` defaults `SetReadLimit` to `32768` bytes. Both server (`Hub.ServeWS`) and CLI (`TunnelClient`) MUST call `conn.SetReadLimit(MaxWireFrameBytes(maxBodyBytes))` immediately after `Accept`/`Dial` or payloads `> ~24 KiB` fail with `StatusMessageTooBig (1009)`.
- **Send Close code BEFORE canceling `Read` context:** Canceling a context passed to `coder/websocket` `Conn.Read` aborts the connection immediately, losing custom close codes (`4001`/`1001`/`1000`). Always call `conn.Close(code, reason)` BEFORE `tc.cancel()`.
- **Dead-peer teardown (`CloseNow`):** On ping timeout or write error (both server `hub.go` AND CLI `tunnel.go`), never call `conn.Close(1001, ...)` (it blocks up to 5s waiting for close-ack). Call `conn.CloseNow()`.
- **Instant supersede wakeup (`closedCh`):** `tunnelConn.failPending` closes `closedCh` so `Hub.Forward` callers waiting in `sendCh` or `errCh` wake immediately without waiting on half-open `conn.Close(4001)` handshake.
- **Presence monotonicity:** `RedisPresenceStore.SetOnline` uses a Lua script parsing `connID` with `tonumber(...)` to reject delayed older `connID` overwrites on the same `instanceID` while allowing overwrites across different `instanceID`s (restart/failover).
- **Shutdown ordering:** `http.Server.Shutdown` does not close hijacked WebSocket connections or active SSE streams; `main.go` MUST shut down in order: `jobWorker.Shutdown` → `drainer.Shutdown` → `tunnelHub.Shutdown` → `sseHandler.Shutdown()` → `srv.Shutdown`.

## Chunk 6 & Adversarial Hardening Invariants
- **JSON redaction fidelity & DoS guard:** `internal/redaction` decodes with `UseNumber()`, re-encodes with `SetEscapeHTML(false)`, runs strictly *after* `htmac.Verify`, caps paths at `256B` / `32` segments / `3` recursive `..` operators, and enforces a `100,000`-step traversal budget (`MaxVisitSteps`).
- **Timestamp skew overflow guard:** `jobs.VerifyWebhookSignature` MUST check Unix-second bounds before `time.Time` comparisons — never negate `now.Sub(t)` (which saturates to `math.MinInt64` for future timestamps `> ~292y`, where `-math.MinInt64 == math.MinInt64 < 0`).
- **Rate-limiter & proxy trust:** `main.go` calls `router.SetTrustedProxies(cfg.TrustedProxies)` (`nil` default) so spoofed `X-Forwarded-For` cannot bypass IP rate limits; `RedisRateLimiter.Allow` uses an atomic Lua script that sets/repairs `EXPIRE` whenever `count == 1 || ttl < 0`.
- **JSON body caps (`413`):** Control-plane `/api/v1/*` JSON routes use `MaxJSONBodyMiddleware(1 MiB)` (`http.MaxBytesReader`) and check `*http.MaxBytesError` to return `413` instead of `400`.
- **Burst lock & final status on cancel:** `POST /api/v1/events/:id/burst` pre-acquires `lock:burst:{endpoint_id}` with `job_id` (released if `Dispatch` fails or on early `ExecuteBurst` lookup/validation errors); lock conflict (`ErrBurstAlreadyRunning`) releases `idem:burst:{job_id}` rather than marking `done`; `defer` compare-and-delete release & final `job:result:{job_id}` writes use `context.WithoutCancel(ctx)` + `2s`.
- **Delayed job status TTL:** `POST /api/v1/events/:id/schedule-replay` sets initial `job:result:{job_id}` TTL to `max(1h, delay_sec + 1h)`; `Executor` refreshes TTL to `1h` on `running`/`completed`/`failed`.

## Go Workspace (`go.work`), Toolchain & Migration Idempotency
- Keep `go.work` at repo root so `go test ./services/server/...` works from root.
- Keep `go 1.27.1` in `go.mod`/`go.work` (host is `1.27.1`, Docker builder is `1.27.5`).
- Never edit `0001_init.sql` once applied to a volume; add new numbered `*.sql` files.
- Keep `output: "standalone"` and `HOSTNAME=0.0.0.0` in `apps/web/Dockerfile`.
