# WebSocket Tunnel Protocol & CLI Runtime (Chunk 3)

## Endpoint & Handshake
- Route: `GET /ws/tunnel?endpoint=<slug>` with header `Authorization: Bearer <cli_token>` (`services/server/internal/tunnel/hub.go`, `Hub.ServeWS`).
- Missing `?endpoint=` → HTTP `400`. Server shutting down → HTTP `503`.
- Auth/ownership rejection:
  - Non-WebSocket HTTP requests: HTTP `401` (invalid/revoked token) / `403` (missing, sandbox, or unowned endpoint).
  - WebSocket upgrades: accept and immediately send WS Close `4002` (invalid/revoked token) or `4003` (missing/sandbox/unowned) with zero frames read and zero hub registration.
- Library: `github.com/coder/websocket v1.8.14` on both `services/server` and `cli/hooktap`.

## Wire Frames (`protocol.go`)
- JSON text envelopes with `body_b64` (`base64.StdEncoding` over exact raw bytes):
  - Server → CLI: `RequestFrame{type:"http_request", request_id:"req_<32 hex>", event_id, trigger_type, method, subpath, query_string, headers, body_b64}`.
  - CLI → Server: `ResponseFrame{type:"http_response", request_id, status_code, headers, body_b64, duration_ms, error}`.
- Wire size cap: `conn.SetReadLimit(base64.EncodedLen(maxBodyBytes) + 128 KiB)` (~`2.93 MiB` for `2 MiB` body) applied on **both** server and CLI immediately after `Accept`/`Dial`.
- Close codes: `4001` superseded by newer CLI; `4002` invalid/revoked token; `4003` endpoint not owned; `1001` server graceful shutdown; `1000` CLI graceful disconnect.

## Concurrency, Serialization & Correlation Map
- **Single-writer serialization:** Both server `tunnelConn` and CLI `runSession` own a dedicated `writeLoop` goroutine as the **sole** caller of `conn.Write` (bounded `sendCh`, cap `64`, `10s` per-write timeout). Callers marshal JSON outside locks and submit `outboundFrame{data, errCh: make(chan error, 1)}`, selecting on `<-tc.ctx.Done()` and `<-forwardCtx.Done()`.
- **Server caps & cleanup:** `MaxInFlightPerTunnel = 64` enforced under `tc.mu`; excess calls fast-fail with `ErrTunnelSaturated` → HTTP `503` + `Retry-After: 1`. `defer tc.removePending(reqID)` guarantees `0` leaked correlation entries on timeout (`FORWARD_TIMEOUT_MS=25000ms` → `504`) or cancel.
- **Single owner of `delivery_attempts`:** `Hub.Forward` records exactly one `delivery_attempts` row for every outcome (`success`, `http_error`, `timeout`, `network_error`, `tunnel_offline`) using `context.WithoutCancel(ctx)` (+ `3s` DB timeout). `ingress.Handler` updates `events.delivery_state` (`delivered`/`failed`/`captured`) and returns exact local status/headers/raw body (with RFC 9110 + `Connection`-nominated hop-by-hop headers stripped).
- **Duplicate CLI superseding (`4001`):** `Hub.register` atomically swaps `hub.tunnels[epID]`, fails old `pending` channels synchronously, and sends Close `4001` before canceling `old.ctx`.
- **Presence (`presence.go`):** Redis `tunnel:online:{endpoint_id}` stores `<instanceID>:<connID>` (`45s` TTL, refreshed on pong). `SetOffline` uses Lua compare-and-delete so an evicted conn never deletes a superseding CLI's key.

## Heartbeats, Backoff & Graceful Shutdown
- Server `pingLoop`: sends WS `Ping` every `20s`, `10s` pong deadline; on failure tears down immediately via `conn.CloseNow()` (avoids 5s dead-peer close handshake wait).
- CLI `TunnelClient` (`cli/hooktap/internal/client/tunnel.go`): `readLoop` (keeps `Ping`/`Pong` alive) pushes non-blockingly to `jobCh` (`cap 64`) → `16` fixed workers (`MaxConcurrentForwards`). Queue overflow fast-fails with error frame without blocking `readLoop`.
- CLI local forwarder (`cli/hooktap/internal/forwarder/forwarder.go`): `DisableCompression: true`, `MaxIdleConnsPerHost: 32`, `5s` dial timeout, `http.ErrUseLastResponse` (no redirect following), `io.LimitReader(resp.Body, maxBodyBytes+1)`, strips RFC 9110 + `Connection`-nominated headers (both directions) and outbound `Host`.
- Reconnect: jittered exponential backoff (`1s..30s`, `±25%`), resets after `>= 2s` healthy session; stops immediately on WS `4001`/`4002`/`4003` or HTTP `401`/`403`/`404`.
- Shutdown: server calls `tunnelHub.Shutdown(shutdownCtx)` **before** `srv.Shutdown(shutdownCtx)` (`1001` close, fails pending, clears presence, waits on `hub.wg`). CLI sends `1000` on `SIGINT`/`SIGTERM`, waits up to `3s` for workers, and exits leak-free.
- Chunk 4 seam: `HubOptions.OnConnect func(endpointID string)` (nil in Chunk 3); offline user endpoints currently return `ep.OfflineStatusCode` (`202`/`503`) + `X-HookTap-Status: offline`.
