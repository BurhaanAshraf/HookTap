# Progress & Verification Status

## Chunk Status
- **Chunk 0** (Monorepo Skeleton, Docker Compose, Schema, Crypto, Healthz, Web/CLI Shells): **DONE & VERIFIED**
- **Chunk 1** (L7 Ingress, Raw-Byte Capture, SSE Stream, Quick Capture Sandbox): **DONE & VERIFIED**
- **Chunk 2** (GitHub OAuth, CLI Device-Code Auth, Endpoint CRUD): **DONE & VERIFIED**
- **Chunk 3** (Multiplexed WS Tunnel Hub & `hooktap` CLI): **DONE & VERIFIED**
- **Chunk 4** (Offline Buffering, Auto-Drain, HMAC Verify/Re-Sign, Replay Engine): PENDING
- **Chunk 5** (Next.js 16.5.2 Full Web Inspector UI): PENDING
- **Chunk 6** (Distributed Job Scheduler Integration, Burst/Scheduled Replays, Redaction, Retention): PENDING

## Chunk 3 Verified Commands & Results
- `go test -race -count=1 -v ./services/server/... ./cli/hooktap/...` → `PASS` (zero data races across `auth`, `crypto`, `ingress`, `tunnel`, `cli/hooktap/internal/client`, `cli/hooktap/internal/forwarder`):
  - `TestTunnelMultiplexingNoHeadOfLineBlocking` — 20 concurrent requests (1×`2s` slow, 19×`10ms` fast); #2–#20 finished `< 200ms`, 20 `live`/`success` attempts recorded, `0` pending leaked.
  - `TestTunnelForwardTimeoutCleansPendingMap` — hung target returned `ErrForwardTimeout` (`504`), recorded `status='timeout'`, `0` pending leaked.
  - `TestTunnelDuplicateCLISupersedesWith4001` — CLI #1 closed with `4001`, in-flight forward woke immediately, CLI #2 presence key preserved (compare-and-delete) & forwarding succeeded.
  - `TestTunnelAuthAndOwnershipCloseCodes` — missing `?endpoint=` → HTTP `400`; invalid token → WS `4002`; unowned/sandbox endpoint → WS `4003`.
  - `TestTunnelConcurrencyCapAndBodySizeCap` — `MaxInFlightPerTunnel=2` fast-failed 3rd request (`ErrTunnelSaturated`), `256 KiB` binary payload round-tripped intact, oversized response rejected (`ErrResponseTooLarge`).
  - `TestTunnelHeartbeatPingPongAndTimeout` — healthy peer refreshed presence TTL; stalled peer evicted promptly via `CloseNow()`.
  - `TestTunnelGracefulShutdownNoGoroutineLeaks` — `Hub.Shutdown` sent `1001`, unblocked in-flight forwards, cleared presence, goroutines returned to baseline.
  - `TestIngressUserEndpointTunnelForwarding` — verified `200`/`500` pass-through + `delivery_state`, `504` timeout, `503` saturation + `Retry-After: 1`, `502` local error, offline `202`/`503` + `X-HookTap-Status: offline`.
  - `cli/hooktap/internal/client` & `forwarder` — verified 20-request multiplexing on 16 workers, queue saturation keeping Ping alive, fatal stop on `4001`/`4002`/`4003`, transient reconnect, `DisableCompression` raw gzip preservation, non-redirect preservation, response cap, and clean `1000` shutdown.
- `cd cli/hooktap && go build -o bin/hooktap . && ./bin/hooktap --version` → `hooktap version 0.1.0-dev`.
- `docker compose up --build -d --wait` → All 4 containers (`postgres`, `redis`, `server`, `web`) rebuilt and healthy.
- Live Docker (`:8081`) + CLI + local echo server (`:14000`) smoke checks:
  - `hooktap status` showed `OFFLINE` → offline `POST /in/<slug>/offline-check` returned `202` + `X-HookTap-Status: offline` + `tunnel_offline` attempt.
  - `hooktap connect 14000` auto-selected single endpoint, set Redis `tunnel:online:<id>` (`TTL=44s`), `hooktap status` showed `ONLINE`.
  - `curl -X POST http://localhost:8081/in/<slug>/test?env=smoke -d '{"hello":"world"}'` returned `200` + `{"hello":"world"}` from `:14000`; Postgres confirmed `events.delivery_state='delivered'` and `delivery_attempts` (`trigger_type='live'`, `status='success'`, `response_status_code=200`).
  - `SIGINT` cleanly closed CLI and removed Redis `tunnel:online:<id>`; `hooktap logout` revoked token (`revoked_at IS NOT NULL`) and removed local config.

## Chunk 2 Verified Commands & Results
- `go test -race -v ./services/server/...` → `PASS` (zero data races across `internal/auth`, `internal/crypto`, `internal/ingress`):
  - `TestUnauthenticatedEndpointsReturn401` — `GET`/`POST /api/v1/endpoints` without auth → `401`.
  - `TestEndpointOwnershipIsolationAndSecretNonLeakage` — reserved slug blocked (`400`), `has_hmac_secret: true` with zero secret leakage, `PATCH` `*string` preserve/clear semantics, User B `GET`/`PATCH`/`DELETE` → `404`.
  - `TestUserBOwnershipIsolationOnEventsAndStream` — User B gets `404` on User A's `/events`, `/events/:id`, and `/stream`; unauthenticated gets `401`; sandbox endpoints stay public (`200`).
  - `TestDeviceCodeFlowRevocationAndConcurrentPollRace` — `start` → `poll` (`authorization_pending`) → unauth `approve` (`401`) → lowercase/padded `approve` (`200`) → 10-goroutine concurrent poll race (1 win, 9 `consumed`) → CLI token auth (`200`) → logout revokes token (`401`).
  - `TestGitHubOAuthCSRFNextRedirectAndCookieExpiry` — `dev-login` disabled outside `APP_ENV=test`, signed CSRF `ht_oauth_state` + relative `next` redirect (`/device?code=...`), tampered state rejected (`400`), `ht_oauth_state` expired (`MaxAge=-1`) on callback, open-redirect `//evil.com` sanitized to `/dashboard`.
- `docker compose up --build -d --wait` → All 4 containers (`postgres`, `redis`, `server`, `web`) rebuilt and healthy.
- Live Docker smoke checks (`http://localhost:8081` & `http://localhost:3000`):
  - `GET /api/v1/endpoints` without auth → `401`
  - `POST /api/v1/auth/device/start` → `200` + `POST /api/v1/auth/device/poll` → `400 authorization_pending`
  - `POST /api/v1/auth/dev-login` in `development` → `404`
  - `GET /device` & `GET /dashboard` → `200`

## Known Drift / TODOs
- **Host port overrides (local `.env`):** `docker-compose.yml` defaults remain SPEC ports (`5432`/`6379`/`8080`/`3000`); local gitignored `.env` maps `5433`/`6380`/`8081`/`3000`.
- **Go directive vs. Docker image:** `go.mod` / `go.work` declare `go 1.27.1` (host toolchain); `services/server/Dockerfile` builds on `golang:1.27.5-alpine`.
- **ESLint config deferred to Chunk 5:** `apps/web/package.json` defines `"lint": "eslint ."`; install `eslint` + `eslint-config-next` before Chunk 5's Verification Gate.
