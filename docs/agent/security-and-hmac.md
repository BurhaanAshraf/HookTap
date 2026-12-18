# Security, Crypto & Auth (Chunk 0)

## AES-256-GCM & Token Hashing (`services/server/internal/crypto/aes.go`)
- `const KeySize = 32` (256-bit key).
- Sentinel errors: `ErrInvalidKeyLength`, `ErrCiphertextTooShort`, `ErrDecryptionFailed`.
- `crypto.NewCipher(key []byte) (*Cipher, error)` — Rejects any key where `len(key) != 32`.
- `crypto.NewCipherFromHex(hexKey string) (*Cipher, error)` — Decodes 64-char hex string and calls `NewCipher`.
- `(c *Cipher) Encrypt(plaintext []byte) ([]byte, error)` — Generates a fresh 12-byte random GCM nonce via `crypto/rand`; returns `nonce || ciphertext || auth_tag`.
- `(c *Cipher) Decrypt(ciphertext []byte) ([]byte, error)` — Rejects inputs shorter than `nonceSize + overhead` (`ErrCiphertextTooShort`); verifies GCM auth tag and rejects tampered nonce/body/tag or wrong key (`ErrDecryptionFailed`).
- `crypto.HashToken(token string) []byte` — Returns 32-byte raw SHA-256 digest (for `sessions.token_hash`, `cli_tokens.token_hash`, `device_codes.device_code_hash`).
- `crypto.HashTokenHex(token string) string` — Lowercase hex-encoded SHA-256 digest.
- `crypto.RandomTokenHex(numBytes int) (string, error)` — Cryptographically random hex token generator.

## Key & Secret Config Invariants (`services/server/internal/config/config.go`)
- `ENCRYPTION_KEY`: Required in `APP_ENV=production` (startup fails if unset); falls back to a fixed 32-byte dev hex key in non-production. Must decode to exactly 32 bytes.
- `cmd/server/main.go` validates `crypto.NewCipher(cfg.EncryptionKey)` on boot so misconfigured keys fail fast.
- `SESSION_SECRET`, `SCHEDULER_WEBHOOK_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` are loaded into `Config` (not yet consumed in Chunk 0).

## CORS Middleware (`services/server/cmd/server/main.go`)
- `corsMiddleware(cfg.WebOrigin)` — Only echoes `Access-Control-Allow-Origin` when request `Origin == cfg.WebOrigin`, sets `Access-Control-Allow-Credentials: true`, allows `GET, POST, PATCH, PUT, DELETE, OPTIONS` and `Content-Type, Authorization`, and short-circuits `OPTIONS` with `204`.

## Pending Security Domains
- GitHub OAuth & CLI Device-Code flow → Chunk 2.
- Raw-byte ingress preservation & header masking → Chunk 1.
- HMAC verify/re-sign presets → Chunk 4.
- JSONPath payload redaction & scheduler webhook HMAC verification → Chunk 6.
