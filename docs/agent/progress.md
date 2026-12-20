# Progress & Verification Status

## Chunk Status
- **Chunk 0** (Monorepo Skeleton, Docker Compose, Schema, Crypto, Healthz, Web/CLI Shells): **DONE & VERIFIED**
- **Chunk 1** (L7 Ingress, Raw-Byte Capture, SSE Stream, Quick Capture Sandbox): **DONE & VERIFIED**
- **Chunk 2** (GitHub OAuth, CLI Device-Code Auth, Endpoint CRUD): **DONE & VERIFIED**
- **Chunk 3** (Multiplexed WS Tunnel Hub & `hooktap` CLI): **DONE & VERIFIED**
- **Chunk 4** (Offline Buffering, Auto-Drain, HMAC Verify/Re-Sign, Replay Engine): **DONE & VERIFIED**
- **Chunk 5** (Next.js 16.5.2 Full Web Inspector UI): **DONE & VERIFIED**
- **Chunk 6** (Distributed Job Scheduler Integration, Burst/Scheduled Replays, Redaction, Retention): **DONE & VERIFIED**
- **Chunk 7** (Security Hardening: Findings 1–8, Smoke Suite & CI): **DONE & VERIFIED**
- **Adversarial QA & Security Hardening Pass (v1):** **DONE & VERIFIED** (25/25 findings fixed: `C1–C2`, `H1–H8`, `M1–M9`, `L1–L6`)
- **Single-VM Production Deployment (`t3.micro` + Caddy + GHCR):** **DONE & VERIFIED**

## Chunk 7 Security Hardening Verified Commands & Results
- Scoped `gofmt -l` across all Chunk 7 touched Go files (`git diff --name-only b59b3c9 -- '*.go'`): `0` diffs.
- `go vet ./services/server/... ./cli/hooktap/...` & `go vet -tags=integration ./services/server/internal/ingress/...` → `PASS`.
- `go test -race -count=1 ./services/server/... ./cli/hooktap/...` → `PASS` (all 16 test packages, zero data races).
- `go test -cover ./services/server/internal/... ./cli/hooktap/internal/...` → `PASS` (`ingress` `92.3%`, `forwarder` `92.6%`, `hmac` `91.1%`, `config` `89.7%`, `jobs` `77.0%`, `tunnel` `76.5%`, `crypto` `75.8%`, `redaction` `73.0%`, `dispatcher` `67.4%`, `auth` `67.3%`, `client` `64.4%`, `handler` `59.1%`, `ratelimit` `58.4%`, `sse` `17.0%`).
- Native Go fuzzing (`30s` each, `8.04M` total execs, `0` crashes/failures):
  - `FuzzHMACVerifyAndSign` (`5,056,793` execs, `30.141s`), `FuzzValidatePathsAndRedactJSON` (`320,336` execs, `31.063s`), `FuzzVerifyWebhookSignature` (`686,833` execs, `30.169s`), `FuzzForwarderTargetAndHeaders` (`1,978,721` execs, `31.069s`).
- `./scripts/smoke-security.sh` (isolated `-p hooktap-smoke`, `--env-file /dev/null`, ports `18080`/`13000`/`15432`/`16379`, auto-torn down in `45s`) → `7/7 PASS`: `/api/v1/healthz` + `0002_hmac_enforce.sql`, malicious passthrough header/CSP/MIME sanitization via CLI tunnel, non-sandbox `429` + `Retry-After`, `hmac_enforce=true` (`401` unsigned / `200` signed), sandbox permanent header masking under `?unmask=true`, `/device/start` `429`, and `TestIngressSandboxAtomicCap250ConcurrentPostgres` (`250` concurrent → exact `100` stored + `150` `429`s).
- `apps/web`: `npm run lint`, `npm run typecheck`, `node --experimental-strip-types --test lib/*.test.mts` (`11/11 PASS`), `npm run build` → `PASS`.

## Adversarial QA & Stress Verification Results
- `go vet ./services/server/... ./cli/hooktap/... && go test -race -count=5 ./services/server/... ./cli/hooktap/...` → `PASS` (5 consecutive race runs across all server & CLI packages incl. supersede/drainer/burst chaos, 14-route IDOR matrix, binary/gzip/NUL fidelity, OAuth expiry, config prod guards, CLI terminal sanitization).
- Native Go fuzzing (`15s` each, ~`4.0M` total execs, `0` panics/hangs/corpus failures):
  - `FuzzValidatePathsAndRedactJSON` (`729,097` execs), `FuzzHMACVerifyAndSign` (`2,380,118` execs), `FuzzVerifyWebhookSignature` (`554,473` execs), `FuzzForwarderTargetAndHeaders` (`333,302` execs).
- `apps/web`: `node --test lib/security.test.mts` (`3/3 PASS` on both Node `26.13.1` and `node:22-alpine` `v22.24.0`), `npm run lint` (`0` errors, `0` warnings), `npm run typecheck` (`0` errors), `npm run build` (`PASS`).
- Live Docker Compose stress (`9/9 PASS` on `:8081` server, `:3000` web, Postgres 17, Redis 7.4, rebuilt CLI):
  - Healthz/web `200`, `dev-login` `404`; `C1` `$..` bomb `400` + 60-deep redaction `13.4ms` + live IDOR `404`; `C2` extreme timestamps (`12000000000`, `MaxInt64`) `401`.
  - `H1`/`M2`/`M6`/`H7`: NUL+invalid-UTF8+gzip binary SHA-256 parity, `is_binary=true`, Postgres `?q=probe` `200`, `OPTIONS` webhook `200`, uppercase-UUID SSE live delivery.
  - `H3`/`H8`/caps: spoofed `X-Forwarded-For` blocked (`429` + `Retry-After`, Redis `TTL=60s`); exact `100 KiB`/`2 MiB`/`1 MiB` vs `+1` (`200`/`413`); `>1 MiB` `/device/poll` JSON (`413`).
  - `H4`/`H6`/`L1`/`H7`: `505`→`500` buffer overflow + mid-drain `4001` supersede preserved presence & drained `500` events (`LLEN=0`); `100×@20` concurrent burst race (`202`+`409 BURST_ALREADY_RUNNING`, `100` rows, lock released); endpoint delete evicted CLI (`4003`); `SIGINT` with open SSE exited `0` in `0.76s`.

## Chunk 6 Verified Commands & Results
- `go test -race -count=1 ./services/server/... ./cli/hooktap/...` → `PASS` (zero data races across all server & CLI packages, including new `internal/redaction`, `internal/dispatcher`, `internal/jobs`, `internal/handler/jobs_test.go`, and `TestIngressRedactionAfterHMACPreservesLiveForward`).
- `cd apps/web && npm run lint && npm run typecheck && npm run build` → `PASS` (0 ESLint errors, 0 TypeScript errors, clean Next.js `16.5.2` standalone build with wired `BurstModal` Bulk/Scheduled/Burst controls).
- `docker compose up --build -d --wait && cd cli/hooktap && go build -o bin/hooktap .` → All 4 containers (`postgres`, `redis`, `server`, `web`) rebuilt and healthy; CLI built cleanly.
- Live Docker (`:8081` server + `:3000` web + `:14000` local target + `hooktap connect`) E2E smoke checks:
  - `GET /api/v1/healthz` → `200 {"postgres":"ok","redis":"ok","status":"ok"}`.
  - **Redaction:** Signed Stripe JSON payload with `redact_json_paths: ["$.card.number","$.password"]` → `hmac_verified=true`, `is_redacted=true`, stored body redacted with `"[REDACTED]"` & unescaped `&`/`<`/`>`, live `:14000` received original unredacted bytes.
  - **Scheduled Replay (`delay_sec: 3`):** Initial `job:result:{id}` TTL `3603s`, executed in `3.42s`, `1` `scheduled_replay` attempt recorded in Postgres.
  - **Bulk Replay (3 events):** Completed in `12ms`, `succeeded=3`.
  - **Burst Test (`count: 20, concurrency: 5`):** `status_counts={"200":15,"409":5}`, `p95=10ms`, `20` `burst_test` rows in Postgres, `lock:burst:{ep}` released (`EXISTS=0`), `events.delivery_state='delivered'` untouched.
  - **Webhook HMAC & Retention:** Unsigned / stale (`-400s`) / tampered `POST /internal/jobs/retention` → `401`/`401`/`401`; signed retention deleted `1` expired event (`now() - 1h`) + `1` expired sandbox endpoint while preserving unexpired event.
  - **Web Inspector:** `GET http://localhost:3000/endpoints/<id>` → HTTP `200`.

## Chunk 5 Verified Commands & Results
- `go test -race -count=1 -v ./services/server/...` → `PASS` (zero data races, including new `TestEventsHMACFilterAndUnmaskToggle`: `?hmac_verified=true|false`, `400` on invalid value, default header masking vs. `?unmask=true` + `Cache-Control: no-store`, `401`/`404` ownership isolation).
- `cd apps/web && npm run lint && npm run typecheck && npm run build` → `PASS` (0 ESLint errors under `eslint-config-next@16.5.2`, 0 TypeScript errors, clean Next.js `16.5.2` standalone build with `/`, `/dashboard`, `/device`, `/endpoints/[id]`).
- `docker compose up --build -d --wait` → All 4 containers (`postgres`, `redis`, `server`, `web`) rebuilt and healthy.
- Live Docker (`:3000` web + `:8081` server + `:14000` local server + `hooktap connect`) smoke checks:
  - `GET /`, `/dashboard`, `/device`, `/endpoints/smoke-id` → all HTTP `200`.
  - Authenticated SSE stream delivered 2 live `event: webhook` frames without refresh.
  - `?hmac_verified=true` → `1`, `?hmac_verified=false` → `1`, `?hmac_verified=bad` → `400`.
  - `GET /events/:id` masked `Authorization` as `[MASKED]`; `?unmask=true` revealed value with `Cache-Control: no-store`.
  - Replay after flipping `:14000` from `500` → `200` recorded `[manual_replay(200), live(500)]` newest-first for side-by-side diffing.

## Chunk 4 Verified Commands & Results
- `go test -race -count=1 -v ./services/server/... ./cli/hooktap/...` → `PASS` (zero data races across `auth`, `crypto`, `handler`, `hmac`, `ingress`, `tunnel`, `cli/hooktap/internal/{client,forwarder}`):
  - `TestHMACGoldenVectorsAndTampering` — GitHub, Stripe (multi-`v1`, whitespace trim, numeric `t=`, fresh timestamp re-sign), Razorpay, Generic (empty header guard) verify + re-sign; 1-byte tampering fails.
  - `TestBufferCapAndOldestEviction` — FIFO + `maxEvents=3` cap retains newest 3 events.
  - `TestOfflineBufferAndReconnectAutoDrain` — 5 buffered events (+ 1 deleted `db.ErrNotFound` skipped) auto-drained on WS connect with `<= 5` concurrency, `buffer_drain`/`success` rows, `delivery_state='delivered'`, empty buffer.
  - `TestDrainerMidDrainDisconnectRequeuesAndRetriggersOnSupersede` — `ErrTunnelSaturated` + mid-drain `ErrTunnelOffline` re-queue to head (`LPUSH`) and `retrigger` delivers all 4 events exactly once with zero loss.
  - `TestDrainerShutdownStopsPopAndCompletesInFlight` — `Drainer.Shutdown` halts new pops while completing in-flight item and leaving remaining 4 buffered.
  - `TestIngressHMACVerificationAndOfflineBuffering` — valid Stripe raw-byte sig → `hmac_verified=true`, 1-byte tamper → `false`; offline user endpoint returns `202` + `X-HookTap-Status: buffered` + `delivery_state='buffered'`.
  - `TestReplayEditAndResignStripeAndListAttempts` — original `manual_replay` strips `Content-Length`/hop headers without mutating `delivery_state`; edited Stripe payload with `resign_with_secret: true` verifies cleanly (`edited_replay`); both `edited_body`+`edited_body_b64` → `400`; offline → `409 TUNNEL_OFFLINE`; sandbox → `400`; non-owner → `404`; `/attempts` newest-first.
- `cd cli/hooktap && go build -o bin/hooktap . && ./bin/hooktap replay --help` → succeeded.
- `docker compose up --build -d --wait` → All 4 containers (`postgres`, `redis`, `server`, `web`) rebuilt and healthy.
- Live Docker (`:8081`) + CLI + Stripe-verifying `:14000` server smoke checks:
  - 5 signed Stripe webhooks while offline → all `202` + `X-HookTap-Status: buffered`, Redis `LLEN=5`, `TTL=604800`.
  - `hooktap connect 14000` → Redis `LLEN=0`, Postgres confirmed 5 `hmac_verified=t`, `delivery_state='delivered'`, `buffer_drain`/`success` (`200`, `sig_valid: true`).
  - `hooktap replay <id>` (`manual_replay`) & `hooktap replay <id> --body ... --resign` (`edited_replay`) → both `200 OK` (`sig_valid: true` on edited 35-byte payload); `GET /events/:id/attempts` listed `[edited_replay, manual_replay, buffer_drain]`; offline `hooktap replay <id>` returned `409 TUNNEL_OFFLINE`.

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

## CI & Publish Workflows (`.github/workflows/{ci,publish}.yml`)
- **`ci.yml`:** `push` to `main` & `pull_request` (`go-test`: `go vet` default + `integration` tag, `go test -race -count=1`, CLI build; `web-check`: Node `22`, `npm ci`, `lint`, `typecheck`, `lib/*.test.mts`, `build`; `security-smoke`: isolated `./scripts/smoke-security.sh`).
- **`publish.yml`:** `push` to `main` & `workflow_dispatch`; builds & pushes `linux/amd64` images `ghcr.io/burhaanashraf/hooktap-{server,web}` (`latest`, `sha-<7hex>`) with `NEXT_PUBLIC_API_URL=` same-origin build arg for `web`.
- **Prod deployment verification:** `go vet` + `go test -race -count=1` (`PASS`), `apps/web` `node --test lib/security.test.mts` (`4/4 PASS` on Node `26.13.1` & `node:22-alpine`), `npm run lint` + `typecheck` + `NEXT_PUBLIC_API_URL="" npm run build` (`PASS`, zero `localhost:8080` in client chunks), `docker compose -f docker-compose.prod.yml config` (`PASS` with & without `.env.prod.example`), `caddy:2-alpine caddy validate` (`PASS` with & without `ACME_EMAIL`).

## Known Drift / TODOs
- **Host port overrides (local `.env`):** `docker-compose.yml` defaults remain SPEC ports (`5432`/`6379`/`8080`/`3000`); local gitignored `.env` maps `5433`/`6380`/`8081`/`3000`.
- **Go directive vs. Docker image:** `go.mod` / `go.work` declare `go 1.27.1` (host toolchain); `services/server/Dockerfile` builds on `golang:1.27.5-alpine`.
