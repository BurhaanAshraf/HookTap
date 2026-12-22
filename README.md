# HookTap

Self-hosted webhook tunnel, real-time inspector, offline buffer, and replay/burst engine for local development.

[![CI](https://github.com/BurhaanAshraf/HookTap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BurhaanAshraf/HookTap/actions/workflows/ci.yml)
![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![Next.js 16.5](https://img.shields.io/badge/Next.js-16.5-000000?logo=nextdotjs&logoColor=white)
![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)
![Redis 7.4](https://img.shields.io/badge/Redis-7.4-DC382D?logo=redis&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

## Quick Start (CLI)

1. **Install `hooktap`** (macOS / Linux — downloads the latest release, verifies its SHA256 checksum against `checksums.txt`, and installs to `~/.local/bin` by default; override with `INSTALL_DIR`):

```bash
curl -fsSL https://hooktap.duckdns.org/install.sh | sh
```

For Windows, `.deb`, `.rpm`, or manual archives (`linux`/`darwin`/`windows` on `amd64`/`arm64`), download from [GitHub Releases](https://github.com/BurhaanAshraf/HookTap/releases/latest).

2. **Authenticate and forward webhooks to localhost:**

```bash
hooktap login
hooktap connect 4000
```

> Release binaries default to `https://hooktap.duckdns.org`. For a local self-hosted stack, pass `--server http://localhost:8080` or set `HOOKTAP_SERVER_URL=http://localhost:8080`.

3. **Uninstall:**

```bash
rm -f ~/.local/bin/hooktap
# Optional: remove saved CLI credentials and config
rm -rf ~/.config/hooktap
```

## Key Capabilities

- **Multiplexed WebSocket Tunneling:** Streams concurrent webhook requests over a single CLI WebSocket (`/ws/tunnel?endpoint=<slug>`) to `localhost` without head-of-line blocking, preserving exact raw request/response bytes (`DisableCompression: true`, no redirect following).
- **Zero-Loss Offline Buffering & Auto-Drain:** When your CLI is disconnected, non-sandbox endpoints persist events (`202` or `503`), queue up to `500` event IDs in Redis, and automatically drain them on reconnect with bounded concurrency and pacing.
- **Raw-Byte HMAC Verification, Opt-in Enforcement & Edit/Re-Sign:** Constant-time HMAC-SHA256 verification and server-side re-signing for **GitHub**, **Stripe** (multi-`v1`, overflow-safe `±300s` live timestamp tolerance, fresh timestamp re-sign), **Razorpay**, and **Generic** custom headers using AES-256-GCM encrypted secrets. Endpoints can opt into strict `hmac_enforce` mode to fail closed (`401`) before storage, forwarding, or SSE publish.
- **JSONPath PII Redaction:** Redacts configured JSON fields (`$.card.number`, `$..password`, `$.items[*].ssn`) to `"[REDACTED]"` *after* HMAC verification and *before* PostgreSQL storage, while forwarding original unredacted bytes to live tunnels so localhost signature checks still pass.
- **Real-Time Web Inspector (Next.js 16 + SSE):** Live `EventSource` stream with method/state/HMAC/body filtering, sensitive header masking on user endpoints (masked by default, owner-only `?unmask=true` with `Cache-Control: no-store`), binary hex/base64 inspection, side-by-side response diffing, and POSIX-safe Copy as cURL (`-g`, base64 binary piping).
- **Scheduled, Bulk & Burst Replay:** Schedule delayed replays (`1..86400s`), bulk-replay up to `50` events, or run concurrent burst tests (`1..100` copies, `1..20` concurrency) with latency percentiles (`min`/`avg`/`p95`/`max`) via a pluggable `JobDispatcher`.
- **Anonymous Quick Capture Sandboxes:** Spin up 24h zero-login webhook endpoints (`POST /api/v1/sandbox`, `100 KiB` payload cap, `100` events, `30 req/min/IP`) that permanently mask sensitive headers (`Authorization`, `Cookie`, `X-Api-Key`) to `[MASKED]` at ingress before storage (`?unmask=true` is disabled on sandboxes).

## Architecture Overview

```mermaid
flowchart LR
    Sender["Webhook Sender"] -->|"ANY /in/:slug/*subpath"| Ingress["Go Server Ingress (HMAC + JSONPath Redaction)"]

    Ingress --> PG[("PostgreSQL 17 (endpoints, events, attempts)")]
    Ingress --> Redis[("Redis 7.4 (Presence, Buffer, Rate Limits, SSE)")]

    Ingress -->|"Live Forward"| Hub["WS Tunnel Hub (Single-Writer, 64 In-Flight)"]
    Redis -->|"Reconnect Auto-Drain"| Drainer["Single-Flight Drainer"] --> Hub
    Hub <-->|"GET /ws/tunnel (JSON + base64)"| CLI["hooktap CLI (16 Workers)"]
    CLI <-->|"Raw HTTP (DisableCompression)"| Local["Localhost Target"]

    Web["Next.js Web Inspector (:3000)"] <-->|"REST API + SSE"| ServerAPI["Go Server REST & SSE (:8080)"]
    ServerAPI <--> PG
    ServerAPI <--> Redis

    ServerAPI -->|"Schedule / Bulk / Burst"| Disp["JobDispatcher Seam"]
    Disp -->|"DISPATCHER=redis"| LocalQ["Redis Queues + Local Worker"]
    Disp -->|"DISPATCHER=scheduler"| ExtSched["External Scheduler (POST /v1/jobs)"]
    LocalQ --> Exec["Job Executor (Replay / Burst / Retention)"]
    ExtSched -->|"HMAC + 5m Skew POST /internal/jobs/*"| Exec
    Exec --> Hub
    Exec --> PG
```

## Quick Start (Self-Hosted Docker Compose)

### 1. Start the Full Stack

```bash
cp .env.example .env
docker compose up --build -d
```

Verify the server is healthy:

```bash
curl http://localhost:8080/api/v1/healthz
# {"postgres":"ok","redis":"ok","status":"ok"}
```

Open the Web Inspector at **http://localhost:3000** (either click **Create Quick Capture** for an instant anonymous sandbox, or configure GitHub OAuth credentials in `.env` to manage persistent endpoints at `/dashboard`).

### 2. Install or Build the `hooktap` CLI

Use the prebuilt CLI installer from [Quick Start (CLI)](#quick-start-cli) (passing `--server http://localhost:8080` for local Compose), or build from source (defaults to `http://localhost:8080`):

```bash
cd cli/hooktap
go build -o bin/hooktap .
./bin/hooktap --version
```

### 3. Authenticate, Connect & Send a Test Webhook

If you don't already have a local app listening on port `4000`, start a temporary Python receiver in one terminal:

```bash
python3 - <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer

class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        print(f"POST {self.path}\n{body}\n", flush=True)
        payload = b'{"ok":true}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

HTTPServer(("127.0.0.1", 4000), Receiver).serve_forever()
PY
```

Then authenticate, open the tunnel, and send a test webhook:

```bash
# Authenticate via browser Device Code flow (opens /device)
hooktap login --server http://localhost:8080

# Tunnel webhooks from your endpoint to the local receiver on port 4000
hooktap connect 4000 --endpoint <your-slug>

# In another terminal, send a webhook to the ingress URL
curl -X POST http://localhost:8080/in/<your-slug>/webhooks/stripe \
  -H "Content-Type: application/json" \
  -d '{"type":"payment_intent.succeeded","amount":4200}'
```

For an anonymous sandbox without logging in:

```bash
curl -s -X POST http://localhost:8080/api/v1/sandbox
# Returns { "id", "slug", "ingress_url", "expires_at", ... }
```

> **Note:** If ports `5432`, `6379`, or `8080` are already bound on your host, override `POSTGRES_HOST_PORT`, `REDIS_HOST_PORT`, `SERVER_HOST_PORT`, and `NEXT_PUBLIC_API_URL` in `.env` before running `docker compose up --build -d`.

## CLI Reference

Global flag available on all commands: `--server <url>` (overrides `HOOKTAP_SERVER_URL` and `~/.config/hooktap/config.json`).

| Command | Flags / Arguments | Description |
| :--- | :--- | :--- |
| `hooktap login` | — | Runs the browser OAuth Device Code flow and atomically writes the CLI token (`0600`) to `~/.config/hooktap/config.json` (honors `HOOKTAP_CONFIG` / `XDG_CONFIG_HOME`). |
| `hooktap logout` | — | Revokes the active CLI Bearer token (`POST /api/v1/auth/logout`) and removes local credentials. |
| `hooktap status` | — | Displays the configured server, authenticated GitHub handle, and each endpoint's `ONLINE`/`OFFLINE` tunnel state and ingress URL. |
| `hooktap connect <port\|url>` | `-e, --endpoint <slug>`, `--timeout <dur>` (`25s`), `--max-body-bytes <bytes>` (`2097152`) | Connects a multiplexed WebSocket tunnel forwarding live webhooks to a local port (`3000`) or explicit URL (`http://localhost:4000/webhooks`). Auto-selects the endpoint if you own exactly one. |
| `hooktap replay <event_id>` | `--body <string>`, `--resign` | Replays a captured event (`manual_replay`) through the active CLI tunnel. Supplying `--body` or `--resign` dispatches an `edited_replay` (optionally re-signed with the endpoint's HMAC secret). |

## Engineering & Security Highlights

- **Single-Writer Multiplexed Tunnel:** Both server and CLI isolate all WebSocket writes in a single `writeLoop` goroutine (`sendCh` cap `64`, `10s` write timeout) with a `64` in-flight cap per tunnel (`503` + `Retry-After: 1` on saturation). Duplicate CLI connections supersede cleanly with WS close `4001` (waking blocked forwards immediately via `closedCh`), invalid tokens receive `4002`, unowned/sandbox endpoints receive `4003`, dead peers tear down via `CloseNow()`, and Redis presence uses a monotonic `tonumber(connID)` Lua script (`SetOnline`) paired with compare-and-delete (`SetOffline`).
- **Offline Buffering & Auto-Drainer:** Offline non-sandbox webhooks push atomically to `buffer:{endpoint_id}` via Lua (`RPUSH` + `LTRIM -500 -1` + `EXPIRE`). Reconnecting triggers a single-flight `Drainer` (`5` workers, `50ms` pacing, `200ms–1s` saturation backoff) that re-queues items to the head (`LPUSH`) on mid-drain disconnect, saturation, or forced shutdown.
- **Cryptographic & PII Guarantees:** HMAC-SHA256 verification runs over exact `raw_body` bytes before JSONPath redaction (`UseNumber()` + `SetEscapeHTML(false)` preserves 64-bit ints and `&`/`<`/`>`). Redaction rules are capped (`<= 50` rules, `<= 256B`, `<= 32` segments, `<= 3` recursive `..` operators) with a `100,000`-step traversal budget against `$..` recursion bombs. HMAC secrets and pending device-code tokens are encrypted at rest with AES-256-GCM and zeroed (`clear(secret)`) after use.
- **Pluggable `JobDispatcher` Seam:** Business logic executes identically in `DISPATCHER=redis` (local ready list + delayed ZSET promoted atomically via Lua) and `DISPATCHER=scheduler` (strict 6-field REST `POST ${SCHEDULER_API_URL}/v1/jobs` with `max_attempts: 4`, `Idempotency-Key`, `10s` timeout, jittered retries on transport/`429`/`5xx`). `/internal/jobs/{replay,burst,retention}` routes verify per-API-key raw-body HMAC-SHA256 and overflow-safe `±5m` timestamp skew, hand off slow bursts/bulk replays asynchronously with `202 Accepted` after `5s` (bounded `10m` background context + `40s` `lock:burst:*` heartbeat), and enforce retry-safe Redis idempotency (`idem:replay:*`, `idem:burst:*`).
- **Ingress Passthrough Hardening & Optional Split Origin:** Tunneled `/in/*` responses pass through `SanitizeResponseHeaders` (stripping `Set-Cookie*`, `Content-Security-Policy*`, `Strict-Transport-Security`, `Clear-Site-Data`, `Public-Key-Pins`, `Refresh`, `Alt-Svc`, `X-Frame-Options`, `Permissions-Policy`, `Access-Control-*`, `Cross-Origin-*`, `Content-Length`, and hop-by-hop headers), unconditionally force `Content-Security-Policy: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and default `Cache-Control: no-store`, and neutralize active browser MIME types (`text/html`, `application/xhtml+xml`, `image/svg+xml`, `text/xml`, `application/xml`) to `text/plain; charset=utf-8` while preserving exact raw response body bytes (trade-off: XML webhook consumers such as TwiML receive `text/plain; charset=utf-8` instead of `application/xml` on `/in/*` passthrough). For full browser origin separation, configure `INGRESS_PUBLIC_DOMAIN` + `HOOKTAP_INGRESS_DOMAIN` with `CADDYFILE=./deploy/Caddyfile.split-origin` (session cookies remain host-only).
- **Hardening & Adversarial Test Posture:** Verified with `go test -race`, 4 native Go fuzz targets (30s each across `redaction`, `hmac`, `jobs`, and `forwarder`), an isolated end-to-end `./scripts/smoke-security.sh` suite (including a 250-concurrent PostgreSQL advisory-lock sandbox cap test), cross-tenant IDOR matrix, NUL-safe PostgreSQL binary search (`?q=`), `1 MiB` API body caps (`413`), non-local default-secret rejection across `ENCRYPTION_KEY`/`SESSION_SECRET`/`SCHEDULER_WEBHOOK_SECRET`, fail-closed auth/sandbox/job limiters (`503` on Redis outage) vs. fail-open ingress limits (`per-IP`, `per-endpoint`, daily UTC cap), anti-phishing `/device` approval + `/device/deny` + invalid-code lockout, WebSocket `OriginPatterns` enforcement, permanent sandbox ingress header masking, `TRUSTED_PROXIES` anti-spoofing (`nil` default), graceful `SIGINT` shutdown, and CLI/cURL control-character sanitization.

## Configuration

All variables are loaded in [`services/server/internal/config/config.go`](services/server/internal/config/config.go) and wired in [`docker-compose.yml`](docker-compose.yml) (see [`.env.example`](.env.example)).

| Variable | Default | Notes / Production Requirement |
| :--- | :--- | :--- |
| `APP_ENV` | `development` | Set `production` to enable Gin release mode, `Secure` cookies, and fail-fast secret checks. |
| `SERVER_PORT` | `8080` | Internal HTTP listen port for the Go server. |
| `WEB_ORIGIN` | `http://localhost:3000` | Explicit CORS origin echoed with `Access-Control-Allow-Credentials: true`. |
| `INGRESS_BASE_URL` | `http://localhost:8080` | Public base URL used to construct `/in/:slug` ingress URLs (when unset and `INGRESS_PUBLIC_DOMAIN` is set, derived as `<scheme>://<INGRESS_PUBLIC_DOMAIN>`). |
| `INGRESS_PUBLIC_DOMAIN` | *(empty)* | Optional dedicated ingress hostname (e.g., `in.hooktap.example.com`). Enables server-side Host Guard (`404` on `/in/*` for mismatched hosts), decouples `GITHUB_CALLBACK_URL` default onto `WEB_ORIGIN`, and pairs with `HOOKTAP_INGRESS_DOMAIN` + `CADDYFILE=./deploy/Caddyfile.split-origin`. Logs a startup warning in `production` when unset. |
| `WILDCARD_INGRESS_DOMAIN` | *(empty)* | Optional domain enabling `<slug>.<domain>` subdomain ingress routing. |
| `TRUSTED_PROXIES` | *(empty / `nil`)* | Optional comma-separated proxy CIDRs; `nil` ignores spoofed `X-Forwarded-For` headers. |
| `DATABASE_URL` | `postgres://postgres:postgres@postgres:5432/hooktap?sslmode=disable` | PostgreSQL connection string (`pgxpool`). |
| `REDIS_URL` | `redis://redis:6379/0` | Redis URL for presence, offline buffers, rate limits, SSE Pub/Sub, and local job queues. |
| `ENCRYPTION_KEY` | dev 32-byte hex | **Required non-default outside `development`/`test` and on any non-local origin** (64 hex chars / 32 bytes for AES-256-GCM; generate with `openssl rand -hex 32`). |
| `SESSION_SECRET` | dev default | **Required non-default in `production` (`>= 32` bytes) and on any non-local origin**; signs `ht_oauth_state`. |
| `ALLOW_INSECURE_DEFAULT_KEYS` | `false` | Escape hatch (`true`) allowing default dev keys on non-local hosts or non-prod envs with a loud warning; never bypasses `APP_ENV=production`. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | *(empty)* | GitHub OAuth app credentials; callback defaults to `<WEB_ORIGIN>/api/v1/auth/github/callback` when `INGRESS_PUBLIC_DOMAIN` is set, otherwise `<INGRESS_BASE_URL>/api/v1/auth/github/callback`. |
| `MAX_BODY_BYTES` | `2097152` | Max user webhook payload size (`2 MiB`; sandboxes are fixed at `100 KiB`). |
| `FORWARD_TIMEOUT_MS` | `25000` | Per-request timeout (`ms`) waiting for localhost tunnel response (`504` on expiry). |
| `BUFFER_MAX_EVENTS` | `500` | Max queued offline events per endpoint in Redis (`buffer:{endpoint_id}`). |
| `EVENT_RETENTION_DAYS` | `7` | Retention window for captured user events (swept every `15m` or via `/internal/jobs/retention`). |
| `INGRESS_RATE_LIMIT_PER_IP_PER_MIN` / `INGRESS_RATE_LIMIT_PER_ENDPOINT_PER_MIN` / `MAX_EVENTS_PER_ENDPOINT_PER_DAY` | `120` / `600` / `10000` | Non-sandbox `/in/*` rate limits and UTC daily event storage cap enforced before reading body or writing to Postgres. |
| `STRIPE_TIMESTAMP_TOLERANCE_SEC` | `300` | Live ingress `Stripe-Signature` past/future skew tolerance in seconds (`0` disables; stored replay verification remains tolerance-free). |
| `DEVICE_START_RATE_LIMIT_PER_HR` / `DEVICE_POLL_RATE_LIMIT_PER_MIN` / `DEVICE_APPROVE_RATE_LIMIT_PER_MIN` | `20` / `60` / `10` | Fail-closed (`503` on Redis error) rate limits for CLI Device Code auth (`/device/start`, `/device/poll`, `/device/approve` & `/deny`). |
| `DEVICE_APPROVE_MAX_FAILURES` / `DEVICE_APPROVE_LOCKOUT_SEC` | `5` / `300` | Per-user invalid-code lockout threshold and duration (`429` + `Retry-After` even for valid codes while locked). |
| `DISPATCHER` | `redis` | `redis` (in-process worker) or `scheduler` (external REST scheduler). |
| `SCHEDULER_API_URL` / `SCHEDULER_API_KEY` / `SERVER_PUBLIC_URL` | *(empty)* / `http://server:8080` | **Required in `production`** when `DISPATCHER=scheduler` (non-prod logs warning and falls back to `redis`). |
| `SCHEDULER_WEBHOOK_SECRET` | `dev-webhook-secret` | **Required non-default in `production` and on any non-local origin**; authenticates `POST /internal/jobs/*`. |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8080` | Build-time Docker arg (`web.build.args`) inlined into the Next.js client bundle. |
| `POSTGRES_HOST_PORT`, `REDIS_HOST_PORT`, `SERVER_HOST_PORT`, `WEB_HOST_PORT` | `5432`, `6379`, `8080`, `3000` | Optional host port overrides in `docker-compose.yml`. |

Switching from the default in-process Redis worker (`DISPATCHER=redis`) to an external Distributed Job Scheduler requires no code changes:

```env
DISPATCHER=scheduler
SCHEDULER_API_URL=https://scheduler.internal
SCHEDULER_API_KEY=<bearer-key>
SCHEDULER_WEBHOOK_SECRET=<per-api-key-signing-secret>
SERVER_PUBLIC_URL=https://hooktap.example.com
```

Verified `DISPATCHER=scheduler` contract highlights:
- **Strict 6-field submission (`POST ${SCHEDULER_API_URL}/v1/jobs`):** Sends only `type`, `payload` (containing HookTap's `job_id`), `run_at`, `max_attempts: 4`, `idempotency_key`, and `callback_url`, conforming to the scheduler's `DisallowUnknownFields()` decoder.
- **Per-API-key HMAC-SHA256 verification:** `POST /internal/jobs/{replay,burst,retention}` verifies `X-Scheduler-Timestamp` (overflow-safe `±5m` skew) and `X-Scheduler-Signature: sha256=hex(HMAC-SHA256(secret, ts + "." + raw_body))` in constant time over the exact raw request body (`1 MiB` cap) using the owning API key's signing secret (`SCHEDULER_WEBHOOK_SECRET`).
- **Async `202 Accepted` handoff & retry-safe idempotency:** Fast callbacks (`<= 5s`) return `200 OK` synchronously; long bursts and bulk replays return `202 Accepted` after `5s` (comfortably below the scheduler's `10s` callback timeout) while server-scoped background execution continues under a bounded `10m` context with a `40s` `lock:burst:*` heartbeat (`BurstLockTTL/3`). Context cancellation never poisons `idem:burst:*` or unattempted `idem:replay:*` as `"done"`, and duplicate/retried callbacks deduplicate cleanly without re-forwarding copies.
- **Two-service E2E verification:** Run the build-tagged live integration suite against real compiled `Job-Scheduler` and `HookTap` binaries (isolated Docker Postgres/Redis):

```bash
go test -tags=e2e -v -count=1 -timeout=5m ./services/server/e2e -run TestSchedulerE2EIntegration
```

For the full external scheduler payload schema, retry policy, idempotency keys, and HMAC callback contract, see [`docs/agent/scheduler-contract.md`](docs/agent/scheduler-contract.md).

## Development, Testing & CI

GitHub Actions (`.github/workflows/ci.yml`) runs parallel `go-test` (Go from `go.work`) and `web-check` (Node `22`) jobs on every push to `main` and pull request.

```bash
# Go static analysis & race-detector suite (server + CLI via go.work)
go vet ./services/server/... ./cli/hooktap/...
go test -race -count=1 ./services/server/... ./cli/hooktap/...

# Native Go fuzzing targets
go test -fuzz=FuzzValidatePathsAndRedactJSON -fuzztime=15s ./services/server/internal/redaction
go test -fuzz=FuzzHMACVerifyAndSign -fuzztime=15s ./services/server/internal/hmac
go test -fuzz=FuzzVerifyWebhookSignature -fuzztime=15s ./services/server/internal/jobs
go test -fuzz=FuzzForwarderTargetAndHeaders -fuzztime=15s ./cli/hooktap/internal/forwarder

# CLI binary check
cd cli/hooktap && go build -o /tmp/hooktap . && /tmp/hooktap --version

# Web Inspector tests (Node 22+), lint, typecheck & production build
cd apps/web
node --experimental-strip-types --test lib/*.test.mts
npm run lint
npm run typecheck
npm run build

# Isolated end-to-end security smoke suite (uses -p hooktap-smoke on ports 18080/13000/15432/16379)
./scripts/smoke-security.sh
```

## Project Structure & Docs

```text
HookTap/
├── services/server/     # Go API, L7 ingress, WS tunnel hub/drainer, HMAC, redaction, jobs & SSE
├── cli/hooktap/         # Cobra CLI (login, logout, status, connect, replay) + raw-byte forwarder
├── apps/web/            # Next.js 16.5 Web Inspector UI (Sandbox, Dashboard, Device, Inspector)
├── migrations/          # PostgreSQL SQL migrations (0001_init.sql, 0002_hmac_enforce.sql)
├── scripts/             # Isolated security smoke suite (smoke-security.sh)
├── docs/                # Engineering reference docs (docs/agent/) and chunk debriefs (docs/notes/)
├── docker-compose.yml   # Postgres 17, Redis 7.4, Go server, and Next.js standalone web stack
└── go.work              # Go workspace linking services/server and cli/hooktap
```

- **Documentation Index:** [`docs/INDEX.md`](docs/INDEX.md) — map of all architecture, schema/Redis, tunnel protocol, security/HMAC, and gotchas references.
- **Scheduler Contract:** [`docs/agent/scheduler-contract.md`](docs/agent/scheduler-contract.md) — `JobDispatcher` interface, external REST submission contract, and `/internal/jobs/*` webhook verification.
