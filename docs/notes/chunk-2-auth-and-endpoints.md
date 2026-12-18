# Chunk 2 Debrief — GitHub OAuth, CLI Device-Code Auth & Endpoint CRUD

## What Changed
- Added PostgreSQL auth & endpoint CRUD repositories (`services/server/internal/db/auth_repo.go`, `endpoints_repo.go`) covering users, SHA-256 browser sessions, revocable CLI PATs, transactional device-code approval/consumption, and user-owned endpoint CRUD.
- Implemented `services/server/internal/auth/` (`store.go`, `middleware.go`, `oauth.go`, `device.go`, `auth_test.go`) with GitHub OAuth (HMAC-signed `ht_oauth_state` CSRF cookie + validated relative `next` redirect), `HttpOnly` `ht_session` cookies, CLI Device Code flow (`start` / `approve` / `poll`), Bearer PAT authentication, and `APP_ENV=test`-only `DEV_LOGIN_BYPASS`.
- Implemented `services/server/internal/handler/endpoints.go` (`GET/POST /api/v1/endpoints`, `GET/PATCH/DELETE /api/v1/endpoints/:id`) with strict user ownership, DNS-safe lowercase slug validation + reserved-slug blocklist, AES-256-GCM secret encryption, `*string` PATCH preserve/clear semantics, and a zero-leakage `EndpointResponse` DTO (`has_hmac_secret` only).
- Tightened `handler/events.go` and `sse/stream.go` via `OptionalAuth()` so user-owned endpoints enforce `endpoint.user_id == auth_user.id` (`404` for non-owners, `401` for unauthenticated) while sandbox endpoints remain public.
- Built `/device` (CLI Device Code approval with `?code=` prefill and post-login return) and `/dashboard` (endpoint list, create modal, delete action) in `apps/web`.

## Key Design Decisions & Why
- **Single-transaction `ApproveDeviceCodeWithToken` & `FOR UPDATE` `ConsumeDeviceCode`:** Updating `device_codes` (`WHERE status = 'pending' AND expires_at > now()`) before inserting into `cli_tokens` in the same transaction prevents orphaned CLI tokens on invalid/expired codes; locking the row in `ConsumeDeviceCode` guarantees concurrent polls can only ever read and wipe `issued_token_enc` once.
- **Returning `404` instead of `403` to non-owners:** When User B requests User A's endpoint, events, or SSE stream, returning `404` prevents leaking whether a UUID belongs to another user.
- **Signed relative `next` inside `ht_oauth_state`:** Embedding `base64url(next)` inside the HMAC-signed state cookie (and rejecting anything not starting with `/` or starting with `//`) enables seamless `/device?code=XXXX-YYYY` → GitHub OAuth → `/device?code=XXXX-YYYY` return flows without open-redirect vulnerabilities.
- **`*string` for `hmac_secret` on `PATCH`:** Distinguishes an omitted field (`nil` → keep existing encrypted secret) from an explicit empty string (`""` → clear stored secret) so updating an endpoint's name or offline status never accidentally wipes its signing secret.
- **Separate `package auth_test` for integration-style handler tests:** Placing tests in `auth_test` avoids Go import cycles between `internal/auth` and `internal/handler`/`internal/sse` while exercising the real middleware, handlers, and ownership guards together under `-race`.

## Failure Modes & Fixes
- **Concurrent device-code polling race:** Without row locking / mutex serialization, two simultaneous `/device/poll` requests could both read `issued_token_enc` before either marked it `consumed`. Fixed with `SELECT ... FOR UPDATE OF dc` in Postgres and verified with a 10-goroutine concurrent poll test under `go test -race`.
- **Stale CSRF cookie reuse:** Leaving `ht_oauth_state` alive after a failed or succeeded callback widens replay surface. Fixed by expiring `ht_oauth_state` (`MaxAge: -1`) immediately upon entering `GitHubCallback` regardless of outcome.
- **Reserved or malformed custom slugs colliding with app routes:** Allowing slugs like `admin`, `api`, or `ws` would collide with subdomain routing (`WILDCARD_INGRESS_DOMAIN`). Fixed with a strict lowercase DNS-label regex (`^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$`) and reserved-slug blocklist.

## Self-Check Questions
1. Why does `POST /api/v1/auth/device/approve` use `RequireSession()` (browser cookie only) instead of `RequireAuth()` (which also accepts CLI Bearer tokens), and what privilege-escalation risk would exist if a CLI token could approve new device codes?
2. Why does `device_codes.issued_token_enc` store the raw CLI token encrypted with AES-256-GCM instead of storing a SHA-256 hash like `cli_tokens.token_hash`, and why must it be wiped (`NULL`) atomically on the first successful poll?
3. What security vulnerability does `validateRelativeNext` prevent when it rejects `next=//evil.com` even though `//evil.com` starts with a `/`?

## My Notes

