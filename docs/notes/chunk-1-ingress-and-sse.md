# Chunk 1 Debrief — L7 Ingress, Raw-Byte Capture, SSE & Quick Capture Sandbox

## What Changed
- Added `services/server/internal/db/repo.go` (`Repository`) implementing sandbox creation, active endpoint lookups by slug/ID, exact raw-byte `InsertEvent`, paginated/filtered `ListEvents`, and joined `GetEventByID`.
- Implemented `services/server/internal/ingress/` (`handler.go`, `headers.go`, `ratelimit.go`, `handler_test.go`) supporting `ANY /in/:slug`, `ANY /in/:slug/*subpath`, and optional `WILDCARD_INGRESS_DOMAIN` host-header routing, with `io.LimitReader` body enforcement (`100 KB` sandbox / `2 MB` default), RFC 9110 hop-by-hop header stripping, Redis fixed-window rate limiting (`30 req/min/IP` with `Retry-After`), and `100`-event sandbox cap.
- Implemented `services/server/internal/sse/stream.go` (`GET /api/v1/endpoints/:id/stream`) forwarding Redis Pub/Sub `sse:endpoint:{endpoint_id}` events over Server-Sent Events with `15s` keepalive comments.
- Added `services/server/internal/handler/sandbox.go` (`POST /api/v1/sandbox`, `10/hr/IP` rate limit, 24h TTL) and `services/server/internal/handler/events.go` (`GET /api/v1/endpoints/:id/events` and `GET /api/v1/events/:id` with `masked_headers` masking for display).
- Built the zero-login **Quick Capture Sandbox** landing page (`apps/web/components/QuickCaptureSandbox.tsx`, `apps/web/lib/api.ts`, `apps/web/app/page.tsx`) with 1-click sandbox creation, copyable cURL, live `EventSource` streaming, and split-pane request inspection.

## Key Design Decisions & Why
- **Interface seams (`Store`, `RateLimiter`, `EventPublisher`) in `internal/ingress`:** Decoupling the ingress handler from concrete Postgres/Redis clients lets `go test ./services/server/internal/ingress/...` run in ~3ms with deterministic in-memory fakes while sharing the exact production code path for raw-byte capture, `413` limits, `429` rate limits, and wildcard routing.
- **`io.LimitReader(body, limit+1)` instead of trusting `Content-Length`:** Chunked transfer encodings or spoofed headers can omit or lie about `Content-Length`; reading at most `limit+1` bytes guarantees bounded memory usage and accurate `413 Payload Too Large` rejection before persisting.
- **Masking headers at read time (`GET /api/v1/events/:id`), not at ingress:** Keeping raw headers intact in PostgreSQL ensures future replay (Chunk 4) can still forward authentic headers when needed, while API/UI display safely masks `authorization`, `cookie`, and `x-api-key` to `[MASKED]`.
- **`pubsub.Receive(ctx)` before sending `: connected\n\n` in SSE:** Confirming the Redis `SUBSCRIBE` handshake before flushing headers prevents a subtle race where a webhook fired right after the SSE HTTP `200` arrives before Redis registers the subscription.
- **Passing `NEXT_PUBLIC_API_URL` as a Docker build arg:** Because Next.js inlines `NEXT_PUBLIC_*` at build time, wiring `build.args` in `docker-compose.yml` ensures the browser talks to the configured host server port (`8081` locally, `8080` by default).

## Failure Modes & Fixes
- **Invalid UTF-8 crashes when searching binary `raw_body`:** Using `convert_from(raw_body, 'UTF8')` in `ListEvents` would error on arbitrary binary payloads (`0xff`, `0x80`). Fixed by using `convert_from(raw_body, 'LATIN1')` (which maps every byte `0x00..0xff` 1:1) guarded by `octet_length(raw_body) <= 65536`.
- **Dynamic hop-by-hop headers nominated in `Connection`:** RFC 9110 allows clients/proxies to declare custom hop-by-hop headers via `Connection: keep-alive, X-Custom-Hop`. `StripHopByHopHeaders` parses the `Connection` header values and strips both static and nominated headers.
- **Client-side API URL mismatch in Dockerized Next.js:** Runtime-only `environment: NEXT_PUBLIC_API_URL` in `docker-compose.yml` is ignored by Next.js client bundles after `next build`. Fixed by adding `ARG NEXT_PUBLIC_API_URL` in `apps/web/Dockerfile` and `build.args` in `docker-compose.yml`.

## Self-Check Questions
1. Why does `ingress.Handler` read `io.LimitReader(c.Request.Body, limit+1)` instead of `limit`, and what subtle bug would happen if you read `limit` bytes instead?
2. How does Redis Pub/Sub (`sse:endpoint:{endpoint_id}`) behave if a webhook arrives during the 500ms while a browser's `EventSource` is reconnecting, and how does `QuickCaptureSandbox` (or a future inspector) avoid permanently missing that event?
3. Why did we strip RFC 9110 hop-by-hop headers at ingress (including headers dynamically listed in `Connection`), and what can go wrong downstream if `Transfer-Encoding` or `Connection` is blindly forwarded to a local HTTP server?

## My Notes

