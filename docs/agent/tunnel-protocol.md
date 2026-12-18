# WebSocket Tunnel Protocol, Buffering & CLI Runtime (Chunks 3–4)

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
- **Single owner of `delivery_attempts`:** `Hub.Forward` records one `delivery_attempts` row per dispatched forward (`live`, `buffer_drain`, `manual_replay`, `edited_replay`) using `context.WithoutCancel(ctx)` (+ `3s` DB timeout) and returns it on `ForwardResult.Attempt`. Pre-dispatch offline (`tc == nil`) skips inserting an attempt so ingress can buffer cleanly and replay can return `409 TUNNEL_OFFLINE`; mid-flight drops still record `tunnel_offline`.
- **Duplicate CLI superseding (`4001`) & deletion (`4003`):** `Hub.register` atomically swaps `hub.tunnels[epID]`, starts I/O loops before `SetOnline`, fails old `pending` channels + closes `old.closedCh` synchronously (waking `sendCh`/`errCh` waiters immediately), and sends Close `4001` before canceling `old.ctx`. `Hub.DisconnectEndpoint` closes active tunnels with `4003` on endpoint deletion.
- **Presence (`presence.go`):** Redis `tunnel:online:{endpoint_id}` stores `<instanceID>:<connID>` (`45s` TTL, refreshed on pong). `SetOnline` uses a monotonic Lua script (`tonumber(connID)` within same `instanceID`, always allowing cross-instance failover overwrites) + Hub re-assertion; `SetOffline` uses Lua compare-and-delete.

## Heartbeats, Backoff & Graceful Shutdown
- Server `pingLoop`: sends WS `Ping` every `20s`, `10s` pong deadline; on failure tears down immediately via `conn.CloseNow()` (avoids 5s dead-peer close handshake wait).
- CLI `TunnelClient` (`cli/hooktap/internal/client/tunnel.go`): `readLoop` (keeps `Ping`/`Pong` alive) pushes non-blockingly to `jobCh` (`cap 64`) → `16` fixed workers (`MaxConcurrentForwards`). Queue overflow fast-fails with error frame without blocking `readLoop`.
- CLI local forwarder (`cli/hooktap/internal/forwarder/forwarder.go`): `DisableCompression: true`, `MaxIdleConnsPerHost: 32`, `5s` dial timeout, `http.ErrUseLastResponse` (no redirect following), `io.LimitReader(resp.Body, maxBodyBytes+1)`, strips RFC 9110 + `Connection`-nominated headers (both directions) and outbound `Host`.
- Reconnect: jittered exponential backoff (`1s..30s`, `±25%`), resets after `>= 2s` healthy session; stops immediately on WS `4001`/`4002`/`4003` or HTTP `401`/`403`/`404`.
- Shutdown order: `jobWorker.Shutdown` → `drainer.Shutdown` (stops new pops, lets in-flight workers finish/re-queue incl. forced-cancel requeue) → `tunnelHub.Shutdown` (`1001` close, fails pending, clears presence, waits on `hub.wg`) → `sseHandler.Shutdown()` → `srv.Shutdown`. CLI tears down dead writes via `CloseNow()`, sends `1000` on `SIGINT`/`SIGTERM`, waits up to `3s` for workers, and exits leak-free.

## Offline Buffering & Reconnect Auto-Drain (`buffer.go`, `drainer.go`)
- **Offline ingress:** Non-sandbox user endpoints with no active tunnel persist `events.delivery_state='buffered'`, atomically push `event_id` to `buffer:{endpoint_id}` (Lua `RPUSH` + `LTRIM -500 -1` + `EXPIRE 7d`), publish SSE, and return `ep.OfflineStatusCode` (`202`/`503`) with `X-HookTap-Status: buffered`.
- **Single-flight `Drainer`:** Triggered non-blockingly via `HubOptions.OnConnect(epID)` right after `writeLoop`/`readLoop`/`pingLoop` start. Enforces `<= 1` drain loop per endpoint via `active` + `retrigger` maps; checks `retrigger[epID]` before releasing `active[epID]` on **every** exit path (including mid-drain disconnect during CLI superseding).
- **Concurrency, pacing & safety:** Max `5` concurrent workers, `50ms` pacing between dispatches (`200ms–1s` backoff on `ErrTunnelSaturated`, skipping noisy saturation `delivery_attempts`). Missing/deleted events (`db.ErrNotFound`) are skipped cleanly. On `ErrTunnelOffline`, `ErrTunnelSaturated`, or forced shutdown (`context.Canceled && workCtx.Err() != nil`), workers re-queue `event_id` to queue head (`RequeueFront` via Lua `LPUSH` + `LTRIM 0 max-1`) using `context.WithoutCancel` (+ `2s` timeout); `ErrTunnelOffline` also sets `disconnected` to halt further pops immediately. Successful/failed deliveries update `events.delivery_state` (`WithoutCancel` + `2s`) and publish SSE.
- **Replay API & CLI (`replays.go`, `cmd/replay.go`):** `POST /api/v1/events/:id/replay` executes `manual_replay` (original raw bytes) or `edited_replay` (edited/re-signed), strips hop-by-hop + `Content-Length`, returns `409 TUNNEL_OFFLINE` when offline, and appends `delivery_attempts` without mutating `events.delivery_state`. `GET /api/v1/events/:id/attempts` returns newest-first attempts.
