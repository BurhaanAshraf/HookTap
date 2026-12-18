# Security, Crypto & Auth (Chunks 0–1)

## AES-256-GCM & Token Hashing (`services/server/internal/crypto/aes.go`)
- `const KeySize = 32`; sentinel errors: `ErrInvalidKeyLength`, `ErrCiphertextTooShort`, `ErrDecryptionFailed`.
- `NewCipher(key)` / `NewCipherFromHex(hexKey)` — Strictly requires 32-byte key.
- `(c *Cipher) Encrypt(plaintext)` — Random 12-byte GCM nonce per call (`nonce || ciphertext || tag`).
- `(c *Cipher) Decrypt(ciphertext)` — Rejects truncated or tampered nonce/ciphertext/tag or wrong key.
- `HashToken(token)` / `HashTokenHex(token)` — SHA-256 digest for session/CLI/device tokens.
- `RandomTokenHex(numBytes)` — Cryptographically random hex generator (used for sandbox slugs & tokens).

## Raw-Byte Preservation & Header Hygiene (Chunk 1)
- **Exact raw bytes:** `ingress.Handler` reads `io.LimitReader(c.Request.Body, limit+1)` (`100 KB` sandbox / `MAX_BODY_BYTES` normal) and stores raw bytes directly into `events.raw_body BYTEA` without JSON parsing or re-serialization. Oversized requests fail immediately with `413 Payload Too Large`.
- **Hop-by-hop stripping (`internal/ingress/headers.go`):** `StripHopByHopHeaders` removes RFC 9110 hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) plus any header names listed in `Connection`.
- **Display header masking (`internal/handler/events.go`):** `GET /api/v1/events/:id` masks any header in `endpoint.MaskedHeaders` (default `authorization`, `cookie`, `x-api-key`) to `["[MASKED]"]` in the API response while keeping original bytes untouched in Postgres.
- **Sandbox abuse controls:** `10/hr/IP` sandbox creation limit, `30 req/min/IP` ingress limit (`429` + `Retry-After`), `100 KB` max body (`413`), `100` max stored events, `24h` TTL.

## Key Config & CORS (`internal/config/config.go`, `cmd/server/main.go`)
- `ENCRYPTION_KEY` required in `production`; validated via `crypto.NewCipher` on startup.
- `corsMiddleware(cfg.WebOrigin)` echoes `Access-Control-Allow-Origin` only for exact match with `WEB_ORIGIN` (`Credentials: true`).

## Pending Security Domains
- GitHub OAuth & CLI Device-Code flow → Chunk 2.
- HMAC verify/re-sign presets → Chunk 4.
- JSONPath payload redaction & scheduler webhook HMAC verification → Chunk 6.
