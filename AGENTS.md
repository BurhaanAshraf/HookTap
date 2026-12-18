# AGENTS.md — HookTap Engineering & Documentation Rules

This repository is built strictly **one chunk at a time** (Chunk 0 → Chunk 6) following `SPEC.md`. Every session MUST obey the workflow, documentation, and Git/FIDO signing rules below.

## Mandatory Loop (Chunks 1–6)

1. **Read first:** Read the active chunk in `SPEC.md`, then read `docs/INDEX.md`, and open **only** the `docs/agent/*.md` files relevant to the active chunk.
2. **Build & Test:** Implement **only** the requested chunk. Do not implement future chunks or unrequested refactors. Run every build check and acceptance test in that chunk's Verification Gate until 100% green.
3. **Update Docs & Notes:** Update only the affected `docs/agent/*.md` files (creating a new domain file only when code actually touches that domain), update `docs/INDEX.md`, and write `docs/notes/chunk-<N>-<name>.md`.
4. **FIDO-Signed Commit & Explained Push:** Follow the **Git, FIDO Signing & Push Protocol** below — stage files, show staged list and commit message, wait for user confirmation + FIDO touch, run `git commit -S`, verify with `git log -1 --show-signature`, then explain the push and wait for user confirmation before running `git push`.
5. **Stop & Report:** Never start the next chunk automatically. Summarize exact verification command outputs, docs created/updated, and commit/push status, then wait for user go-ahead.

## Git, FIDO Signing & Push Protocol

- **Signed commits only:** Always sign commits (`git commit -S`). NEVER use `--no-gpg-sign`, `-c commit.gpgsign=false`, or any flag that skips signing.
- **Ask for FIDO touch before committing:** The user uses a hardware FIDO authenticator that requires a physical touch and will time out if triggered unexpectedly. Before running `git commit -S`:
  1. Stage the intended files (`git add ...`) and verify `git status --short` (never stage `.env`, secrets, credentials, or build artifacts).
  2. Show the user the exact staged file list and the full proposed commit message.
  3. Explicitly say: **"Ready to commit — confirm and get ready to touch your FIDO key"** and WAIT for the user's reply before executing `git commit -S`.
  4. Immediately after committing, verify the signature with `git log -1 --show-signature`.
- **Commit message quality (not too short, not too long):**
  - **Subject line:** Conventional Commit format `<type>(<scope>): <clear summary>` (max 72 chars; e.g., `feat(foundation): scaffold Chunk 0 services, schema, and healthz`). Never use vague subjects like `update` or `chunk 0`.
  - **Body:** 2–4 concise bullet points explaining *what* changed, *why*, and what checks passed. Keep total length around 5–8 lines.
  - Keep commits clean and logical (e.g., split app code and docs/AGENTS setup into atomic commits when appropriate, or 1 cohesive commit if tightly coupled — state the split first).
- **Explain every push before running it:** Never run `git push` automatically. Before pushing:
  1. Show the target remote/branch and the list of commits to be pushed.
  2. Explain clearly in 2–4 plain sentences **what this push adds or changes on the remote repository** and what state the project will be in after the push.
  3. Ask for the user's confirmation (and remind them to touch their FIDO key if SSH push auth requires touch) before running `git push`.

## Documentation Architecture (`docs/`)

- `docs/INDEX.md` — Lightweight map of every file under `docs/` with a 1-line description. Always read this first before opening domain docs.
- `docs/agent/` — Terse, high-signal engineering reference for agents (bullet points, exact file paths, signatures, ports, env vars, invariants; no prose fluff).
  - **Strict size cap:** Keep every file under ~150 lines; split further if it grows past that.
  - **Strict no-placeholders rule:** Only create a domain file when real code touches that domain.
  - Planned domain files (create only when code exists for them):
    - `docs/agent/progress.md` — Chunk 0–6 status, verified commands, test outputs, known TODOs/drift.
    - `docs/agent/architecture.md` — Service boundaries, ports, directory layout, request/response flows.
    - `docs/agent/data-and-redis.md` — PostgreSQL schema/migrations, indexes, Redis key patterns/TTLs.
    - `docs/agent/tunnel-protocol.md` — WebSocket framing, correlation IDs, heartbeats, concurrency, offline buffering.
    - `docs/agent/security-and-hmac.md` — Auth flows, crypto/AES-256-GCM, raw-byte preservation, HMAC adapters, redaction.
    - `docs/agent/scheduler-contract.md` — `JobDispatcher` interface, REST payloads, HMAC webhook verification.
    - `docs/agent/gotchas.md` — Non-obvious bugs hit, race conditions fixed, and invariants that must never be broken.
- `docs/notes/` — One concise human debrief file per completed chunk (`docs/notes/chunk-<N>-<name>.md`) using this exact 5-section template:
  1. `## What Changed` (3–5 concrete bullets from actual code)
  2. `## Key Design Decisions & Why` (concrete trade-offs)
  3. `## Failure Modes & Fixes` (edge cases handled or issues encountered)
  4. `## Self-Check Questions` (3 sharp interview-style questions — questions only, no answers)
  5. `## My Notes` (leave empty for the user to fill in)
