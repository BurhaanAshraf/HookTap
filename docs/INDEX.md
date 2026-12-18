# HookTap Documentation Index

Read this file first in every session, then open **only** the files relevant to the active chunk.

## Agent Reference (`docs/agent/`)
- `docs/agent/progress.md` — Chunk 0–6 status, Chunk 0 audit & verified command outputs, known TODOs/drift.
- `docs/agent/architecture.md` — Monorepo layout, services, Docker/host ports, Go workspace, CLI & Next.js shell.
- `docs/agent/data-and-redis.md` — PostgreSQL `0001_init.sql` tables/indexes, `pgxpool` & auto-migrator, Redis client setup.
- `docs/agent/security-and-hmac.md` — AES-256-GCM cipher & SHA-256 token hashing (`internal/crypto`), key config, CORS middleware.
- `docs/agent/gotchas.md` — Host port conflicts, Go 1.27.1 vs 1.27.5 toolchain note, `go.work` requirement, migration idempotency.

## Chunk Debrief Notes (`docs/notes/`)
- `docs/notes/chunk-0-foundation.md` — Human debrief for Chunk 0 (monorepo skeleton, Docker Compose, schema, crypto, healthz, web & CLI shells).
