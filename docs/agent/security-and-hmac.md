# Security, Crypto & Auth (Chunks 0–2)

## AES-256-GCM & Token Hashing (`services/server/internal/crypto/aes.go`)
- `NewCipher(key)` / `NewCipherFromHex(hexKey)` — 32-byte key required; `Encrypt` prepends random 12-byte GCM nonce (`nonce || ciphertext || tag`); `Decrypt` rejects truncated/tampered data or wrong key.
- `HashToken(token)` / `HashTokenHex(token)` — SHA-256 digest stored in `sessions.token_hash`, `cli_tokens.token_hash`, `device_codes.device_code_hash`.

## GitHub OAuth & Browser Sessions (`services/server/internal/auth/oauth.go`)
- **CSRF state cookie (`ht_oauth_state`):** `<nonce>|<base64url(next)>.<hex(HMAC-SHA256(SESSION_SECRET, payload))>`, `HttpOnly`, `SameSite=Lax`, `Path=/`, 10m TTL. Verified via `hmac.Equal` and expired immediately (`MaxAge=-1`) on callback regardless of outcome.
- **Relative `next` validation:** Must start with `/` and NOT `//`, no `\`/`\r`/`\n`; invalid values fall back to `/dashboard`.
- **Session cookie (`ht_session`):** 32-byte random hex token (SHA-256 hashed in `sessions`, 7d TTL), `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` enabled on TLS / HTTPS `WEB_ORIGIN` / `production`.
- **Test-only bypass:** `POST /api/v1/auth/dev-login` mounted strictly when `APP_ENV == "test" && DEV_LOGIN_BYPASS == true`.

## CLI Device Code Flow (`services/server/internal/auth/device.go`)
- `POST /api/v1/auth/device/start` → 32-byte hex `device_code` + unambiguous 8-char `XXXX-YYYY` `user_code` (15m TTL).
- `POST /api/v1/auth/device/approve` (`RequireSession`) → normalizes `user_code` (trim+upper), issues `ht_live_<48 hex>`, atomically approves `pending` unexpired row + inserts SHA-256 hash into `cli_tokens` + stores AES-256-GCM ciphertext in `device_codes.issued_token_enc`.
- `POST /api/v1/auth/device/poll` → atomically transitions `approved → consumed`, wipes `issued_token_enc = NULL`, returns `{ token, github_handle }` exactly once.
- `POST /api/v1/auth/logout` deletes browser session cookie and/or revokes Bearer CLI token (`revoked_at = now()`).

## Endpoint Ownership, Slug Hygiene & Secret Non-Leakage (`internal/handler/endpoints.go`)
- Strict ownership (`endpoint.UserID == authUser.ID`) on `/api/v1/endpoints/:id`, `/events`, `/events/:id`, and `/stream` (non-sandbox returns `404` to non-owners, `401` to unauthenticated; sandbox endpoints remain public).
- Custom slugs validated against `^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$` and blocked against reserved names (`api`, `in`, `auth`, `ws`, `healthz`, `dashboard`, `device`, `www`, `admin`).
- `hmac_secret` encrypted via AES-256-GCM on create/patch; `PATCH` uses `*string` (`nil` preserves existing secret, `""` clears it); responses expose `has_hmac_secret: bool` only.

## Raw-Byte Preservation & Header Hygiene (Chunk 1)
- `ingress.Handler` uses `io.LimitReader(body, limit+1)` (`100 KB` sandbox / `2 MB` default), strips RFC 9110 hop-by-hop headers (plus `Connection`-nominated headers), and masks `endpoint.MaskedHeaders` at display time in `GET /api/v1/events/:id`.
- CORS middleware echoes explicit `WEB_ORIGIN` + `Access-Control-Allow-Credentials: true` (never `*`).

## Pending Security Domains
- HMAC verify/re-sign presets → Chunk 4; JSONPath redaction & scheduler webhook HMAC → Chunk 6.
