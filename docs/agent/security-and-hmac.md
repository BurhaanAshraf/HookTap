# Security, Crypto, Auth & HMAC (Chunks 0–6)

## AES-256-GCM & Token Hashing (`services/server/internal/crypto/aes.go`)
- `NewCipher(key)` / `NewCipherFromHex(hexKey)` — 32-byte key required; `Encrypt` prepends random 12-byte GCM nonce (`nonce || ciphertext || tag`); `Decrypt` rejects truncated/tampered data or wrong key.
- `HashToken(token)` / `HashTokenHex(token)` — SHA-256 digest stored in `sessions.token_hash`, `cli_tokens.token_hash`, `device_codes.device_code_hash`.

## GitHub OAuth & Browser Sessions (`services/server/internal/auth/oauth.go`)
- **CSRF state cookie (`ht_oauth_state`):** `<nonce>|<exp_unix>|<base64url(next)>.<hex(HMAC-SHA256(SESSION_SECRET, payload))>`, `HttpOnly`, `SameSite=Lax`, `Path=/`, 10m TTL. Verified via `hmac.Equal` + server-side `now <= exp_unix` check, and expired immediately (`MaxAge=-1`) on callback regardless of outcome.
- **Production secrets (`config.Load`):** Under `APP_ENV=production`, fails fast if `ENCRYPTION_KEY`, `SESSION_SECRET` (non-default, `>= 32` bytes), or `SCHEDULER_WEBHOOK_SECRET` (non-default) is unset/default.
- **Relative `next` validation:** Must start with `/` and NOT `//`, no `\`/`\r`/`\n`; invalid values fall back to `/dashboard`.
- **Session cookie (`ht_session`):** 32-byte random hex token (SHA-256 hashed in `sessions`, 7d TTL), `HttpOnly`, `SameSite=Lax`, `Path=/`, **host-only** (`Domain == ""` intentionally omitted so cookies never leak to an ingress subdomain), `Secure` enabled on TLS / HTTPS `WEB_ORIGIN` / `production`.
- **Test-only bypass:** `POST /api/v1/auth/dev-login` mounted strictly when `APP_ENV == "test" && DEV_LOGIN_BYPASS == true`.

## CLI Device Code Flow (`services/server/internal/auth/device.go`)
- `POST /api/v1/auth/device/start` → 32-byte hex `device_code` + unambiguous 8-char `XXXX-YYYY` `user_code` (15m TTL).
- `POST /api/v1/auth/device/approve` (`RequireSession`) → normalizes `user_code` (trim+upper), issues `ht_live_<48 hex>`, atomically approves `pending` unexpired row + inserts SHA-256 hash into `cli_tokens` + stores AES-256-GCM ciphertext in `device_codes.issued_token_enc`.
- `POST /api/v1/auth/device/poll` → atomically transitions `approved → consumed`, wipes `issued_token_enc = NULL`, returns `{ token, github_handle }` once with `Cache-Control: no-store`.
- `POST /api/v1/auth/logout` deletes browser session cookie and/or revokes Bearer CLI token (`revoked_at = now()`).

## Endpoint Ownership, Slug Hygiene & API Caps (`internal/handler/endpoints.go`, `middleware.go`)
- Strict ownership (`endpoint.UserID == authUser.ID`) on `/api/v1/endpoints/:id`, `/events`, `/events/:id`, and `/stream` (non-sandbox returns `404` to non-owners, `401` to unauthenticated; sandbox endpoints remain public; expired events/sandboxes return `404`).
- Custom slugs validated against `^[a-z0-9][a-z0-9-]{6,61}[a-z0-9]$` (**8–63 chars**, raised from 3 in Finding 3; auto-generated `ep-<12 hex>` and existing shorter DB slugs remain routable) and blocked against reserved names (`api`, `in`, `auth`, `ws`, `healthz`, `dashboard`, `device`, `www`, `admin`).
- `hmac_header_name` validated as RFC 9110 `tchar` token (1–128 chars) and blocked from colliding with `Host`, `Content-Length`, or hop-by-hop headers.
- `hmac_secret` encrypted via AES-256-GCM on create/patch; `PATCH` uses `*string` (`nil` preserves existing secret, `""` clears it); responses expose `has_hmac_secret: bool` and `hmac_enforce: bool` only.
- **Opt-in HMAC Enforcement (Finding 3):** `Create` and `Patch` evaluate the effective post-change state and return `400` if `hmac_enforce == true` while `hmac_provider == "none"`, no non-empty secret is configured, or `hmac_provider == "generic"` without `hmac_header_name`. At `/in/*` ingress (`!ep.IsSandbox && ep.HMACEnforce`), `verifyIngressHMAC` fails closed (`401 {"error":"invalid webhook signature"}`, logs endpoint ID/slug + reason without secret, skips DB insert / tunnel forward / SSE publish) on missing/undecryptable secret, unconfigured provider, verify error, or signature mismatch; `hmac_enforce == false` keeps capture-and-forward (`hmac_verified = false`).
- Control-plane JSON routes enforce `MaxJSONBodyMiddleware(1 MiB)` (`http.MaxBytesReader`) returning `413` on `*http.MaxBytesError`; `router.SetTrustedProxies(cfg.TrustedProxies)` defaults to `nil` (anti-spoofing).

## Raw-Byte Preservation, Ingress Passthrough Isolation & Web/CLI Safety
- `ingress.Handler` uses `io.LimitReader(body, limit+1)` (`100 KiB` sandbox / `2 MiB` default), strips RFC 9110 hop-by-hop + case-insensitive `Connection`-nominated headers, clamps invalid CLI response status codes (`<200 || >599`) to `502`, and masks `endpoint.MaskedHeaders` at display time in `GET /api/v1/events/:id` (`?unmask=true` sets `Cache-Control: no-store`).
- **Ingress Passthrough Defense-in-Depth (`internal/ingress/{headers,handler}.go`, Finding 1):**
  1. **Header Sanitization (`SanitizeResponseHeaders`):** Encapsulated via `responseHeaderPolicy` (easy deny-list → allow-list switch). Case-insensitively drops `Set-Cookie`, `Set-Cookie2`, `Content-Security-Policy`, `Content-Security-Policy-Report-Only`, `Strict-Transport-Security`, `Clear-Site-Data`, `Public-Key-Pins*`, `Refresh`, `Alt-Svc`, `X-Frame-Options`, `Permissions-Policy`, `Access-Control-*`, `Cross-Origin-*`, `Content-Length`, RFC 9110 hop-by-hop, and `Connection`-nominated headers; preserves `Location`, `Content-Type`, `Content-Encoding`, and benign custom headers.
  2. **Forced Safe Browsing Context:** Every `/in/*` response (live, buffered, sandbox, error) unconditionally sets `Content-Security-Policy: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` (if upstream omitted `Cache-Control`). Active browser MIME types parsed via `mime.ParseMediaType` (`text/html`, `application/xhtml+xml`, `image/svg+xml`, `text/xml`, `application/xml`) are rewritten to `text/plain; charset=utf-8` while keeping exact raw response body bytes untouched. **Trade-off:** XML webhook callers (e.g., Twilio TwiML) receive `text/plain; charset=utf-8` on `/in/*` passthrough rather than `application/xml`.
  3. **Split-Origin Isolation (`INGRESS_PUBLIC_DOMAIN` + `deploy/Caddyfile.split-origin`):** When `INGRESS_PUBLIC_DOMAIN` is set, `config.Load()` normalizes the hostname, derives `INGRESS_BASE_URL` if unset (using `WEB_ORIGIN` scheme, defaulting `https` in prod), keeps `GITHUB_CALLBACK_URL` default on `WEB_ORIGIN`, and `ingress.Handler.WithIngressHostGuard` returns `404` on `/in/*` when the request host (without port, case-insensitive) mismatches `INGRESS_PUBLIC_DOMAIN` (or `WILDCARD_INGRESS_DOMAIN`). Logs a startup warning in `production` when `INGRESS_PUBLIC_DOMAIN` is empty.
- **Ingress Rate Limits & Daily Storage Cap (`internal/ratelimit`, `internal/ingress/handler.go`, Finding 2):**
  - Shared `internal/ratelimit` package exports `RateLimiter`, atomic Lua `RedisRateLimiter` (self-healing `INCR`+`EXPIRE`), and `AllowOrDeny(ctx, limiter, key, limit, window, failClosed)` with rate-limited error logging (`10s` throttle) so outages remain observable without log spam (`internal/ingress/ratelimit.go` keeps thin type aliases).
  - Non-sandbox `/in/*` enforces per-IP (`rl:ingress:ip:{ep}:{ip}`, default `120/min`), per-endpoint (`rl:ingress:ep:{ep}`, default `600/min`), and daily UTC cap (`rl:ingress:daily:{ep}:{YYYY-MM-DD}`, default `10000/day`, `48h` TTL) **strictly before** reading `c.Request.Body` and before any Postgres write, returning `429` + `Retry-After` on breach and failing open (`failClosed=false`) on Redis outage. Sandbox limits (`30/min/IP`, `100` events) are unchanged.
- CORS middleware echoes explicit `WEB_ORIGIN` + `Vary: Origin` + `Access-Control-Allow-Credentials: true` (never `*`) and allows non-preflight `OPTIONS` webhooks through to `/in/:slug`.
- `apps/web/lib/curl.ts` uses `curl -g` (`--globoff`), POSIX single-quote escaping, strips control chars from URL/headers, skips `@`-leading headers, and pipes binary or NUL/control-byte bodies via `base64 -d | curl ... --data-binary @-`. CLI (`cmd/connect.go`, `cmd/status.go`) escapes C0/DEL/C1 control chars before terminal output.

## HMAC Verification & Re-Signing (`services/server/internal/hmac/hmac.go`)
- **Providers & formats (constant-time `hmac.Equal` on decoded 32-byte digests over exact `raw_body` bytes):**
  - `github`: `X-Hub-Signature-256` = `sha256=<hex(HMAC-SHA256(secret, raw_body))>`
  - `stripe`: `Stripe-Signature` = `t=<unix_ts>,v1=<hex(HMAC-SHA256(secret, ts + "." + raw_body))>` (trims whitespace around `k=v`, requires positive numeric `t=`, accepts multiple `v1=` values; re-sign uses fresh Unix timestamp via injectable clock).
  - **Stripe Timestamp Tolerance (`VerifyOptions` / `VerifyWithOptions`, Finding 4):** `Verify(...)` wraps `VerifyWithOptions(..., VerifyOptions{})` (`StripeTolerance == 0` disables age check so replaying older stored events still works). Live ingress calls `VerifyWithOptions` with `STRIPE_TIMESTAMP_TOLERANCE_SEC` (default `300`, `0` disables) enforcing past + future skew via overflow-safe Unix-second bounds (`minAllowed = now.Add(-tol).Unix()`, `maxAllowed = now.Add(tol).Unix()`, saturated against `int64` wrap) rather than `abs(now.Sub(ts))`.
  - `razorpay`: `X-Razorpay-Signature` = `<hex(HMAC-SHA256(secret, raw_body))>`
  - `generic`: `<endpoint.hmac_header_name>` = `sha256=<hex(HMAC-SHA256(secret, raw_body))>` (returns `ErrMissingHeaderName` if header name is blank)
- **Secret handling:** `endpoint.EncryptedHMACSecret` is decrypted on demand at ingress verification or `resign_with_secret: true` replay, cleared immediately via `defer clear(secret)`, and never logged or serialized.
- **Replay security & hygiene (`internal/handler/replays.go`):** `POST /api/v1/events/:id/replay` requires `RequireAuth` + strict owner check (`ep.UserID == user.ID`), rejects sandbox endpoints (`400`), rejects ambiguous `edited_body` + `edited_body_b64` (`400`), strips RFC 9110 hop-by-hop + `Content-Length` headers, and removes case-insensitive duplicate signature headers before re-signing.

## JSONPath PII Redaction (`services/server/internal/redaction/redaction.go`)
- Runs at ingress for non-sandbox JSON payloads **strictly after** `htmac.Verify` and **before** `InsertEvent`.
- Replaces matched JSONPath fields (`$.a.b`, `$['a']`, `$.arr[0]`, `$.arr[*]`, `$..key`, depth capped at `64`) with `"[REDACTED]"` and sets `events.is_redacted = true` only when at least one path matched.
- Re-encodes with `json.Decoder.UseNumber()` + `json.Encoder.SetEscapeHTML(false)` (stripping trailing `\n`) so large 64-bit integers and `&`/`<`/`>` in unredacted values are preserved verbatim.
- Live tunnel delivery forwards original unredacted bytes so `localhost` HMAC verification succeeds; PostgreSQL storage, offline drain, UI inspection, and replays use the persisted redacted bytes (`is_redacted = true` triggers UI re-sign warning).
- Endpoint `Create`/`Patch` validate `redact_json_paths` syntax and caps (`<= 50` rules, `<= 256B` length, `<= 32` segments, `<= 3` recursive `..` operators per rule); traversal is bounded at `100,000` steps.

## Internal Job Webhook Verification (`services/server/internal/jobs/security.go`)
- `POST /internal/jobs/{replay,burst,retention}` guarded by `VerifyWebhookMiddleware`: caps body at `1 MiB` (`413`), verifies ASCII-digit `X-Scheduler-Timestamp` within `±5m` skew via overflow-safe Unix-second bounds, and verifies `X-Scheduler-Signature` (`sha256=<hex(HMAC-SHA256(SCHEDULER_WEBHOOK_SECRET, ts + "." + raw_body))>`) via `hmac.Equal`.
- Fails closed (`401`) if secret is empty; `config.Load()` rejects default `"dev-webhook-secret"` when `APP_ENV=production`.
- Handlers unmarshal strictly from the verified raw bytes stored in Gin context (`RawBodyFromContext`), never re-reading `r.Body`.
- `GET /api/v1/jobs/:job_id` enforces `record.UserID == authUser.ID` (`404` for non-owners) and stores only sanitized dispatch errors.
