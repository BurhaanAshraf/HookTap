# HookTap Documentation Index

Read this file first in every session, then open **only** the files relevant to the active chunk.

## Agent Reference (`docs/agent/`)
- `docs/agent/progress.md` — Chunk 0–7 status, verified command outputs, known TODOs/drift.
- `docs/agent/architecture.md` — Monorepo layout, services, Docker/host ports, active endpoints, Next.js & CLI structure, split-origin topology.
- `docs/agent/data-and-redis.md` — PostgreSQL schema/migrations (`0001`, `0002`), `db.Repository` methods (incl. advisory-locked `InsertEventWithCap`), Redis rate-limit/lockout keys, SSE Pub/Sub, `tunnel:online:*` & `buffer:*`.
- `docs/agent/tunnel-protocol.md` — Multiplexed WS wire frames, single-writer serialization, caps, heartbeats, offline buffer/drainer, replay flow & CLI runtime.
- `docs/agent/security-and-hmac.md` — Threat model, AES-256-GCM/SHA-256 crypto, GitHub OAuth, non-local default-key guards, Device Code rate-limiting/lockout/UX, endpoint ownership, opt-in HMAC enforcement, Stripe tolerance, sandbox masking, WS origin checks, JSONPath redaction & `/internal/jobs/*` webhook verification.
- `docs/agent/scheduler-contract.md` — `JobDispatcher` interface (`redis`/`scheduler`), REST submission payloads/timeouts/retries, `/internal/jobs/*` HMAC contract, idempotency keys, burst locks & caps.
- `docs/agent/gotchas.md` — Host port conflicts, `NEXT_PUBLIC_API_URL` build-arg invariant, binary search safety, SSE subscribe guard, `coder/websocket` invariants, Chunk 6 redaction/lock/TTL invariants, `go.work`.

## Chunk Debrief Notes (`docs/notes/`)
- `docs/notes/chunk-0-foundation.md` — Human debrief for Chunk 0 (monorepo skeleton, Docker Compose, schema, crypto, healthz, web & CLI shells).
- `docs/notes/chunk-1-ingress-and-sse.md` — Human debrief for Chunk 1 (L7 ingress, raw-byte capture, Redis rate limiting, SSE streaming, Quick Capture Sandbox).
- `docs/notes/chunk-2-auth-and-endpoints.md` — Human debrief for Chunk 2 (GitHub OAuth, CLI Device-Code flow, Endpoint CRUD, ownership isolation, `/device` & `/dashboard`).
- `docs/notes/chunk-3-tunnel-and-cli.md` — Human debrief for Chunk 3 (Multiplexed WS Tunnel Hub, Redis presence, `delivery_attempts`, and `hooktap` CLI).
- `docs/notes/chunk-4-buffering-hmac-and-replay.md` — Human debrief for Chunk 4 (Redis offline buffering, reconnect auto-drain, HMAC verify/re-sign, Replay API & CLI).
- `docs/notes/chunk-5-web-inspector-ui.md` — Human debrief for Chunk 5 (Next.js 16.5.2 Full Web Inspector UI, SSE state management, DiffViewer, ResignModal, ESLint 9).
- `docs/notes/chunk-6-scheduler-redaction-retention.md` — Human debrief for Chunk 6 (JSONPath PII redaction, `JobDispatcher` seam, HMAC `/internal/jobs/*`, scheduled/bulk/burst replay, retention sweep & BurstModal wiring).
- `docs/notes/chunk-7-security-hardening.md` — Human debrief for Chunk 7 (passthrough sanitization & split-origin, ingress/device rate limiting, opt-in HMAC enforcement, Stripe skew tolerance, non-local default-key guards, permanent sandbox masking, WS origin checks, atomic sandbox cap & smoke suite).
