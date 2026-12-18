# Chunk 4 Debrief — Offline Buffering, Auto-Drain, HMAC Verify/Re-Sign & Replay Engine

## What Changed
- Added `services/server/internal/hmac/` (`hmac.go`, `hmac_test.go`) implementing constant-time HMAC-SHA256 verification and re-signing over exact raw bytes for `github`, `stripe` (multi-`v1`, whitespace-trimmed, strict numeric `t=`, fresh timestamp re-sign), `razorpay`, and `generic` (with empty header guard).
- Added `services/server/internal/tunnel/buffer.go` (`RedisBufferStore` with atomic Lua `RPUSH` + `LTRIM -500 -1` + `EXPIRE 7d` and `LPUSH` head re-queue) and `services/server/internal/tunnel/drainer.go` (`Drainer` wired to `HubOptions.OnConnect` with single-flight + retrigger, 5-worker concurrency cap, and 50ms pacing).
- Integrated HMAC ingress verification (`events.hmac_verified`) and offline Redis buffering (`delivery_state='buffered'`, `X-HookTap-Status: buffered`) into `services/server/internal/ingress/handler.go`, and exposed `buffered_count` in `services/server/internal/handler/endpoints.go`.
- Added `services/server/internal/handler/replays.go` (`POST /api/v1/events/:id/replay`, `GET /api/v1/events/:id/attempts`), `ListDeliveryAttemptsByEvent` in `db/attempts_repo.go`, and `cli/hooktap/cmd/replay.go` (`hooktap replay <event_id> [--body ...] [--resign]`).

## Key Design Decisions & Why
- **Strict DB `trigger_type` enum alignment:** Used `buffer_drain`, `manual_replay`, and `edited_replay` matching `migrations/0001_init.sql`'s `CHECK` constraint, and kept `events.delivery_state` untouched on manual/edited replays (only `buffer_drain` transitions `buffered` → `delivered`/`failed`) per `SPEC.md`.
- **Single-flight `Drainer` with universal `retrigger` check:** Checking `retrigger[epID]` before releasing `active[epID]` on **every** exit path guarantees a superseding CLI #2 connecting mid-drain seamlessly picks up re-queued items without spawning duplicate drain loops or leaving events stranded.
- **Pre-dispatch offline skip in `Hub.Forward`:** Skipping `delivery_attempts` insertion when `tc == nil` (pre-dispatch offline) ensures offline ingress buffers cleanly without bogus `tunnel_offline` rows before `buffer_drain` runs, and offline replays return `409 TUNNEL_OFFLINE` cleanly — while mid-flight disconnects still record `tunnel_offline`.
- **On-demand secret decryption + `clear(secret)`:** Endpoint HMAC secrets are decrypted only during ingress verification or `resign_with_secret: true` replay, zeroed immediately via `clear(secret)`, and never logged or serialized.
- **Shutdown ordering (`drainer.Shutdown` → `tunnelHub.Shutdown` → `srv.Shutdown`):** `Drainer.Shutdown` cancels its pop context first so no new items are popped while in-flight drain workers finish or re-queue cleanly via `context.WithoutCancel` (+ `2s` timeout).

## Failure Modes & Fixes
- **Mid-drain disconnect / saturation event loss:** Workers catching `ErrTunnelOffline` or `ErrTunnelSaturated` atomically restore `event_id` to the head of `buffer:{endpoint_id}` via Lua `LPUSH` + `LTRIM 0 max-1` under a detached `2s` context so no buffered webhook is lost.
- **Deleted/expired buffered event IDs:** If `GetEventByID` returns `db.ErrNotFound` during drain, the worker skips it cleanly instead of stalling or re-queueing forever.
- **Stale `Content-Length` & duplicate signature headers on edited replays:** `POST /api/v1/events/:id/replay` strips RFC 9110 hop-by-hop headers plus any case-insensitive `Content-Length`, rejects payloads setting both `edited_body` and `edited_body_b64` (`400`), and removes prior case-insensitive copies of the provider signature header before re-signing.
- **`OnConnect` startup ordering:** Moved `HubOptions.OnConnect(ep.ID)` in `Hub.ServeWS` immediately after `writeLoop`/`readLoop`/`pingLoop` launch so reconnect draining never races tunnel startup.

## Self-Check Questions
1. Why must `Drainer` check `retrigger[epID]` on *every* exit path (including `disconnected == true`) rather than only when `LPOP` returns empty?
2. Why does `POST /api/v1/events/:id/replay` strip `Content-Length` and operate directly on exact raw bytes instead of unmarshaling and re-marshaling JSON before computing a Stripe or GitHub HMAC?
3. What happens in `Drainer` if the server receives `SIGTERM` while 3 buffered webhooks are mid-flight and 20 remain in `buffer:{endpoint_id}`?

## My Notes
