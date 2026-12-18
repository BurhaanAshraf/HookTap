# Chunk 3 Debrief — Multiplexed WebSocket Tunnel Hub & `hooktap` Go CLI

## What Changed
- Added `services/server/internal/tunnel/` (`protocol.go`, `presence.go`, `hub.go`, `hub_test.go`) serving `GET /ws/tunnel?endpoint=<slug>` with Bearer CLI token auth (`4002`), ownership checks (`4003`), duplicate-CLI superseding (`4001`), Redis presence (`tunnel:online:{endpoint_id}` with Lua compare-and-delete), `20s`/`10s` Ping/Pong heartbeats, per-tunnel concurrency & body-size caps, and `Hub.Forward` correlation routing.
- Added `services/server/internal/db/attempts_repo.go` (`InsertDeliveryAttempt`, `UpdateEventDeliveryState`) and made `Hub.Forward` the single owner for recording `delivery_attempts` across all outcomes (`success`, `http_error`, `timeout`, `network_error`, `tunnel_offline`).
- Integrated `tunnel.Hub` into `services/server/internal/ingress/handler.go` (live forwarding for non-sandbox endpoints, `504`/`502`/`503`/offline `202`/`503` responses), `services/server/internal/handler/endpoints.go` (live `tunnel_online` field), and `services/server/cmd/server/main.go` (`tunnelHub.Shutdown` before `srv.Shutdown`).
- Implemented the `hooktap` Go CLI (`cli/hooktap/cmd/{login,logout,connect,status}.go`, `internal/config`, `internal/client`, `internal/forwarder`) with `0600` config storage, a 16-worker multiplexed tunnel client with jittered exponential backoff (`1s..30s`), and a raw-byte localhost HTTP forwarder (`DisableCompression: true`, non-redirecting).

## Key Design Decisions & Why
- **Dedicated `writeLoop` goroutine + buffered `errCh` (`cap 1`) on both server and CLI:** Strictly serializes every `conn.Write` call without holding a mutex across JSON marshaling, eliminates concurrent-write panics structurally, and ensures `writeLoop` can never block on a caller that timed out or disconnected.
- **Lua compare-and-delete on `tunnel:online:{endpoint_id}`:** Storing `<instanceID>:<connID>` as the Redis key value and deleting only on exact match guarantees an evicted CLI's delayed teardown can never delete a superseding CLI's presence key.
- **Fixed 16-worker CLI pool + bounded 64-slot non-blocking `jobCh`:** Allows bursts (such as the 20-concurrent-request acceptance test) to complete without head-of-line blocking while guaranteeing `readLoop` never blocks and can always respond to WebSocket `Ping` control frames.
- **Server `MaxInFlightPerTunnel = 64` & `DisableCompression: true` on CLI forwarder:** Bounds server memory under slow-localhost floods (`503` + `Retry-After: 1`) while keeping raw response bytes and `Content-Encoding` headers completely unmutated through the tunnel.
- **Strict Chunk 3 vs. Chunk 4 boundary:** Offline user endpoints persist `captured` + `tunnel_offline` attempt and return `202`/`503` (`X-HookTap-Status: offline`), leaving Redis offline buffering (`buffer:{endpoint_id}`) and auto-drain on `HubOptions.OnConnect` cleanly for Chunk 4.

## Failure Modes & Fixes
- **Dead-peer close-handshake stall caught by `TestTunnelHeartbeatPingPongAndTimeout`:** Calling `conn.Close(1001, ...)` after a Ping timeout blocked up to 5s inside `coder/websocket` waiting for a dead peer's close-ack. Switched ping-timeout and write-error paths to `conn.CloseNow()`, dropping zombie eviction time from ~5s to `< 1ms` while keeping graceful `conn.Close(4001/1001/1000)` for live peers.
- **`coder/websocket` context-cancel close trap:** Canceling the context passed to `conn.Read` aborts the socket before custom close codes reach the wire. Fixed by always invoking `conn.Close(code, reason)` **before** calling `tc.cancel()`.
- **Default `32 KiB` WS read limit:** Explicitly applied `conn.SetReadLimit(MaxWireFrameBytes(maxBodyBytes))` on both server and CLI so up to `2 MiB` raw payloads (base64-encoded) never fail with `1009`.
- **Persisting timeout attempts after deadline expiry:** Used `context.WithoutCancel(ctx)` with a fresh `3s` DB timeout inside `recordAttempt` and `updateDeliveryState` so `timeout` attempts and `failed` event states reliably persist even after `forwardCtx` hits its deadline.

## Self-Check Questions
1. Why must `conn.Close(4001, ...)` be called *before* canceling the `tunnelConn` context in `coder/websocket`, and why does `pingLoop` intentionally use `conn.CloseNow()` instead?
2. How does the CLI prevent 16 stalled local HTTP requests from causing the server's 20s/10s WebSocket Ping/Pong heartbeat to time out and disconnect the tunnel?
3. If CLI #1 is superseded by CLI #2 for the same endpoint, what prevents CLI #1's delayed teardown from either removing CLI #2 from the in-memory hub map or deleting CLI #2's `tunnel:online:{endpoint_id}` key in Redis?

## My Notes
