# Progress & Verification Status

## Chunk Status
- **Chunk 0** (Monorepo Skeleton, Docker Compose, Schema, Crypto, Healthz, Web/CLI Shells): **DONE & VERIFIED**
- **Chunk 1** (L7 Ingress, Raw-Byte Capture, SSE Stream, Quick Capture Sandbox): PENDING
- **Chunk 2** (GitHub OAuth, CLI Device-Code Auth, Endpoint CRUD): PENDING
- **Chunk 3** (Multiplexed WS Tunnel Hub & `hooktap` CLI): PENDING
- **Chunk 4** (Offline Buffering, Auto-Drain, HMAC Verify/Re-Sign, Replay Engine): PENDING
- **Chunk 5** (Next.js 16.5.2 Full Web Inspector UI): PENDING
- **Chunk 6** (Distributed Job Scheduler Integration, Burst/Scheduled Replays, Redaction, Retention): PENDING

## Chunk 0 Verified Commands & Results
- `docker compose up --build -d --wait` → All 4 containers (`postgres`, `redis`, `server`, `web`) healthy.
- `curl -sf -i http://localhost:8081/api/v1/healthz` → `200 OK` `{"postgres":"ok","redis":"ok","status":"ok"}`.
- `curl -sf -o /dev/null -w "%{http_code}" http://localhost:3000` → `200`.
- `go test -v ./services/server/internal/crypto/...` → `PASS` (`TestAES256GCMRoundTrip`, `TestAES256GCMNonceUniqueness`, `TestAES256GCMTamperedCiphertextRejected`, `TestInvalidKeyLengthsRejected`, `TestHashToken`).
- `psql "postgres://postgres:postgres@localhost:5433/hooktap?sslmode=disable" -c "\dt" -c "\di"` → All 7 spec tables + `schema_migrations` (8 tables, 21 indexes).
- `cd cli/hooktap && go build -o bin/hooktap . && ./bin/hooktap --version` → `hooktap version 0.1.0-dev`.

## Chunk 0 Spec Audit & Known Drift / TODOs
- **No blocking Chunk 0 spec gaps.** All 5 Chunk 0 Verification Gate items pass.
- **Host port overrides (local `.env`):** Host ports `5432`, `6379`, `8080` are occupied locally; `docker-compose.yml` defaults remain SPEC ports (`5432`/`6379`/`8080`/`3000`) with env overrides, and gitignored `.env` maps `5433`/`6380`/`8081`/`3000`.
- **Go directive vs. Docker image:** `services/server/go.mod`, `cli/hooktap/go.mod`, and `go.work` declare `go 1.27.1` (matching local host toolchain), while `services/server/Dockerfile` builds on `golang:1.27.5-alpine` per `SPEC.md`.
- **ESLint config deferred to Chunk 5:** `apps/web/package.json` defines `"lint": "eslint ."`, but `eslint` and `eslint-config-next` are not yet in `devDependencies` (add before Chunk 5 verification gate).
- **`Makefile` `migrate` target:** Defaults `DATABASE_URL` to `localhost:5432`; pass `DATABASE_URL=postgres://postgres:postgres@localhost:5433/hooktap?sslmode=disable` on this host if invoking manually.
