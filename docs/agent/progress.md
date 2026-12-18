# Progress & Verification Status

## Chunk Status
- **Chunk 0** (Monorepo Skeleton, Docker Compose, Schema, Crypto, Healthz, Web/CLI Shells): **DONE & VERIFIED**
- **Chunk 1** (L7 Ingress, Raw-Byte Capture, SSE Stream, Quick Capture Sandbox): **DONE & VERIFIED**
- **Chunk 2** (GitHub OAuth, CLI Device-Code Auth, Endpoint CRUD): PENDING
- **Chunk 3** (Multiplexed WS Tunnel Hub & `hooktap` CLI): PENDING
- **Chunk 4** (Offline Buffering, Auto-Drain, HMAC Verify/Re-Sign, Replay Engine): PENDING
- **Chunk 5** (Next.js 16.5.2 Full Web Inspector UI): PENDING
- **Chunk 6** (Distributed Job Scheduler Integration, Burst/Scheduled Replays, Redaction, Retention): PENDING

## Chunk 1 Verified Commands & Results
- `go test -v ./services/server/internal/ingress/... ./services/server/internal/crypto/...` → `PASS` (exact JSON whitespace/key-order & binary raw-byte preservation, `413` on 101 KB sandbox body, `429` + `Retry-After` on 31st req/min, wildcard subdomain routing, plus all crypto tests).
- `docker compose up --build -d --wait` → All 4 containers (`postgres`, `redis`, `server`, `web`) rebuilt and healthy.
- Live E2E check (`http://localhost:8081` + `http://localhost:3000`):
  - Landing page serves `Create Quick Capture` (`200 OK`).
  - `POST /api/v1/sandbox` creates 24h sandbox endpoint (`201 Created`).
  - `POST /in/:slug/webhook` persists exact raw bytes, returns `200 OK` with `X-HookTap-Event-Id`, and delivers live SSE `event: webhook` in `8.8ms` (`< 500ms`).
  - `GET /api/v1/events/:id` returns `Authorization: ["[MASKED]"]` with exact raw body intact.
  - `GET /api/v1/endpoints/:id/events?method=POST&q=...` returns filtered paginated results.
  - `101 KB` payload to live sandbox returns `413 Payload Too Large`.

## Known Drift / TODOs
- **Host port overrides (local `.env`):** `docker-compose.yml` defaults remain SPEC ports (`5432`/`6379`/`8080`/`3000`); local gitignored `.env` maps `5433`/`6380`/`8081`/`3000`.
- **Go directive vs. Docker image:** `go.mod` / `go.work` declare `go 1.27.1` (host toolchain); `services/server/Dockerfile` builds on `golang:1.27.5-alpine`.
- **ESLint config deferred to Chunk 5:** `apps/web/package.json` defines `"lint": "eslint ."`; install `eslint` + `eslint-config-next` before Chunk 5's Verification Gate.
- **Auth on `/api/v1/endpoints/:id/*` and `/api/v1/events/:id`:** Currently accessible for sandbox testing; Chunk 2 will enforce user ownership on non-sandbox endpoints.
