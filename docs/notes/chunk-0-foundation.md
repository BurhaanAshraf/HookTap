# Chunk 0 Debrief — Foundation, Schema, Crypto & Compose Stack

## What Changed
- Created the monorepo skeleton (`services/server`, `cli/hooktap`, `apps/web`, `migrations`, `Makefile`, `.env.example`, `.gitignore`, `go.work`) and containerized all four services (`postgres:17-alpine`, `redis:7.4-alpine`, `server` on `golang:1.27.5-alpine`, `web` on `node:22-alpine`) in `docker-compose.yml` with healthchecks.
- Implemented `migrations/0001_init.sql` with all 7 core tables (`users`, `sessions`, `cli_tokens`, `device_codes`, `endpoints`, `events`, `delivery_attempts`) and their indexes, plus a transactional auto-migration runner (`services/server/internal/db/migrate.go`) that runs on server boot and tracks state in `schema_migrations`.
- Built the Go server foundation (`internal/config`, `internal/db` on `pgxpool`, `internal/handler/health.go`) exposing `GET /api/v1/healthz` to actively ping PostgreSQL and Redis and return `200` (`ok`) or `503` (`degraded`).
- Implemented `services/server/internal/crypto/aes.go` (AES-256-GCM authenticated encryption with per-call random nonces + SHA-256 token hashing) with unit tests covering round-trips, nonce uniqueness, tampered nonce/ciphertext/tag rejection, wrong keys, and invalid key lengths.
- Scaffolded the `apps/web` Next.js 16.5.2 (Tailwind CSS 4, standalone output) shell and the `cli/hooktap` Cobra CLI binary (`hooktap --version`).

## Key Design Decisions & Why
- **Root `go.work` with separate `go.mod` files:** Keeping `services/server/go.mod` and `cli/hooktap/go.mod` separate prevents server dependencies (Gin, pgx, Redis) from bloating the static CLI binary, while `go.work` lets root-level commands like `go test ./services/server/internal/crypto/...` work seamlessly.
- **Transactional startup migrations + `IF NOT EXISTS`:** Running SQL migrations automatically inside a transaction per file on server boot guarantees a fresh `docker compose up` immediately has a ready schema, while `IF NOT EXISTS` keeps manual `make migrate` idempotent.
- **AES-256-GCM with prepended random nonce (`nonce || ciphertext || tag`):** Storing the 12-byte random nonce alongside each ciphertext avoids separate nonce columns and guarantees identical secrets encrypt to distinct ciphertexts while providing built-in tamper detection via GCM's authentication tag.
- **Fail-fast boot & bounded healthz pings:** The server validates `ENCRYPTION_KEY` length/hex, Postgres, migrations, and Redis before accepting traffic, and `/api/v1/healthz` enforces a 3-second context timeout so a stalled dependency cannot hang health probes indefinitely.
- **Next.js `output: "standalone"` in Docker:** Produces a minimal production `node:22-alpine` image (`node server.js`) without shipping full `node_modules`.

## Failure Modes & Fixes
- **Host port collisions (`5432`, `6379`, `8080` already bound):** Initial `docker compose up` failed because local Postgres/Redis and `job-scheduler-callback-1` occupied those ports. Fixed by making all four host port bindings configurable in `docker-compose.yml` (`${*_HOST_PORT:-...}`) and adding a gitignored `.env` (`5433`, `6380`, `8081`, `3000`) while keeping internal container ports unchanged.
- **Host vs. container Go minor version mismatch:** Host runs `go1.27.1` while the Docker builder uses `golang:1.27.5-alpine`. Declaring `go 1.27.1` in `go.mod` / `go.work` avoids forcing a toolchain download during local host tests while compiling cleanly in the `1.27.5` container.
- **Tampered or truncated secrets at rest:** `crypto.Decrypt` explicitly checks `len(ciphertext) < nonceSize + overhead` before slicing to prevent slice-bounds panics on corrupted DB rows, and fails closed if any bit of the nonce, ciphertext, or GCM tag is modified.

## Self-Check Questions
1. Why does `internal/crypto/aes.go` generate a fresh random 12-byte nonce on every `Encrypt` call instead of reusing a static nonce or deriving one from the plaintext, and what breaks cryptographically if a GCM nonce is ever reused with the same key?
2. Why does `migrations/0001_init.sql` store `events.raw_body` as `BYTEA` instead of `JSONB` (while `headers_json` and `masked_headers` use `JSONB`), and how does that choice protect downstream webhook verification?
3. Why did we expose `GET /api/v1/healthz` to actively `Ping` both PostgreSQL and Redis with a short context timeout rather than returning a static `200 OK`, and what trade-off does that introduce if `/healthz` is used as a Kubernetes liveness vs. readiness probe?

## My Notes

