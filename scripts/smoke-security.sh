#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_NAME="hooktap-smoke"

export SERVER_HOST_PORT=18080
export WEB_HOST_PORT=13000
export POSTGRES_HOST_PORT=15432
export REDIS_HOST_PORT=16379
export APP_ENV=test
export DEV_LOGIN_BYPASS=true
export WEB_ORIGIN="http://localhost:${WEB_HOST_PORT}"
export INGRESS_BASE_URL="http://localhost:${SERVER_HOST_PORT}"
export NEXT_PUBLIC_API_URL="http://localhost:${SERVER_HOST_PORT}"
export INGRESS_RATE_LIMIT_PER_IP_PER_MIN=4
export INGRESS_RATE_LIMIT_PER_ENDPOINT_PER_MIN=20
export MAX_EVENTS_PER_ENDPOINT_PER_DAY=1000
export DEVICE_START_RATE_LIMIT_PER_HR=3

SERVER_URL="http://127.0.0.1:${SERVER_HOST_PORT}"
PG_DSN="postgres://postgres:postgres@127.0.0.1:${POSTGRES_HOST_PORT}/hooktap?sslmode=disable"

TMP_DIR="$(mktemp -d)"
PIDS=()

cleanup() {
  local exit_code=$?
  for pid in "${PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
  echo "[smoke] tearing down isolated compose project ${PROJECT_NAME}..."
  (cd "$REPO_ROOT" && docker compose --env-file /dev/null -p "$PROJECT_NAME" down -v >/dev/null 2>&1 || true)
  exit "$exit_code"
}
trap cleanup EXIT

fail() {
  echo "[smoke] FAIL: $*" >&2
  exit 1
}

echo "[smoke] building hooktap CLI..."
(cd "$REPO_ROOT/cli/hooktap" && go build -o "$TMP_DIR/hooktap" .)

echo "[smoke] starting isolated compose stack (${PROJECT_NAME}: pg=${POSTGRES_HOST_PORT}, redis=${REDIS_HOST_PORT}, server=${SERVER_HOST_PORT})..."
(cd "$REPO_ROOT" && docker compose --env-file /dev/null -p "$PROJECT_NAME" up --build -d --wait postgres redis server)

# ---------------------------------------------------------------------------
# 1. /api/v1/healthz + migration 0002_hmac_enforce.sql applied cleanly
# ---------------------------------------------------------------------------
echo "[smoke] 1/7 verifying /api/v1/healthz and migration 0002_hmac_enforce.sql..."
HEALTHZ="$(curl -fsS "${SERVER_URL}/api/v1/healthz")"
echo "$HEALTHZ" | grep -q '"status":"ok"' || fail "unexpected healthz response: $HEALTHZ"

MIG_0002="$(cd "$REPO_ROOT" && docker compose --env-file /dev/null -p "$PROJECT_NAME" exec -T postgres \
  psql -U postgres -d hooktap -tAc "SELECT filename FROM schema_migrations WHERE filename='0002_hmac_enforce.sql'")"
[[ "$MIG_0002" == "0002_hmac_enforce.sql" ]] || fail "migration 0002_hmac_enforce.sql not recorded (got: '$MIG_0002')"
echo "[smoke] 1/7 PASS"

# Authenticate test user via test-only dev-login + Device Code flow for CLI token
COOKIE_JAR="$TMP_DIR/cookies.txt"
curl -fsS -c "$COOKIE_JAR" -X POST "${SERVER_URL}/api/v1/auth/dev-login" \
  -H "Content-Type: application/json" \
  -d '{"github_id":9001,"github_handle":"smoketester"}' >/dev/null

DEV_START="$(curl -fsS -X POST "${SERVER_URL}/api/v1/auth/device/start")"
DEVICE_CODE="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["device_code"])' <<< "$DEV_START")"
USER_CODE="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["user_code"])' <<< "$DEV_START")"

curl -fsS -b "$COOKIE_JAR" -X POST "${SERVER_URL}/api/v1/auth/device/approve" \
  -H "Content-Type: application/json" \
  -d "{\"user_code\":\"${USER_CODE}\",\"token_name\":\"smoke-cli\"}" >/dev/null

DEV_POLL="$(curl -fsS -X POST "${SERVER_URL}/api/v1/auth/device/poll" \
  -H "Content-Type: application/json" \
  -d "{\"device_code\":\"${DEVICE_CODE}\"}")"
CLI_TOKEN="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' <<< "$DEV_POLL")"
[[ "$CLI_TOKEN" == ht_live_* ]] || fail "failed to obtain CLI token via device flow"

CLI_CFG="$TMP_DIR/cli-config.json"
python3 - "$CLI_CFG" "$SERVER_URL" "$CLI_TOKEN" <<'PY'
import json, os, sys
path, server_url, token = sys.argv[1:4]
with open(path, "w") as f:
    json.dump({"server_url": server_url, "token": token, "github_handle": "smoketester"}, f)
os.chmod(path, 0o600)
PY

# Start local malicious HTTP receiver returning text/html + Set-Cookie + <script>
RECEIVER_PORT=18999
EXPECTED_RAW_BODY='<html><body><script>alert("xss")</script></body></html>'
python3 - "$RECEIVER_PORT" "$EXPECTED_RAW_BODY" >"$TMP_DIR/receiver.log" 2>&1 <<'PY' &
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

port = int(sys.argv[1])
payload = sys.argv[2].encode("utf-8")

class MaliciousHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "ht_session=evil; Path=/")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass

HTTPServer(("127.0.0.1", port), MaliciousHandler).serve_forever()
PY
PIDS+=("$!")

# Wait until local malicious receiver is listening
for _ in $(seq 1 30); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', ${RECEIVER_PORT}), 0.2); s.close()" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

wait_tunnel_online() {
  local ep_id="$1"
  for _ in $(seq 1 50); do
    local ep_json
    ep_json="$(curl -fsS -b "$COOKIE_JAR" "${SERVER_URL}/api/v1/endpoints/${ep_id}")"
    if echo "$ep_json" | grep -q '"tunnel_online":true'; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

# ---------------------------------------------------------------------------
# 2. Malicious receiver passthrough sanitization via CLI tunnel
# ---------------------------------------------------------------------------
echo "[smoke] 2/7 verifying malicious passthrough response sanitization via CLI tunnel..."
EP1_JSON="$(curl -fsS -b "$COOKIE_JAR" -X POST "${SERVER_URL}/api/v1/endpoints" \
  -H "Content-Type: application/json" \
  -d '{"name":"Smoke Passthrough","slug":"smoke-pass-01"}')"
EP1_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<< "$EP1_JSON")"

HOOKTAP_CONFIG="$CLI_CFG" "$TMP_DIR/hooktap" connect "$RECEIVER_PORT" \
  --endpoint smoke-pass-01 --server "$SERVER_URL" >"$TMP_DIR/cli1.log" 2>&1 &
PIDS+=("$!")
wait_tunnel_online "$EP1_ID" || fail "CLI tunnel for smoke-pass-01 did not come online"

PASS_STATUS="$(curl -sS -o "$TMP_DIR/pass_body.bin" -D "$TMP_DIR/pass_hdrs.txt" -w '%{http_code}' \
  -X POST "${SERVER_URL}/in/smoke-pass-01" \
  -H "Content-Type: application/json" -d '{"probe":"xss"}')"
[[ "$PASS_STATUS" == "200" ]] || fail "passthrough expected 200, got $PASS_STATUS"

grep -qi '^set-cookie:' "$TMP_DIR/pass_hdrs.txt" && fail "Set-Cookie leaked through /in/* passthrough"
grep -qi "^content-security-policy:.*sandbox; default-src 'none'" "$TMP_DIR/pass_hdrs.txt" || fail "missing forced sandbox CSP"
grep -qi '^x-content-type-options:.*nosniff' "$TMP_DIR/pass_hdrs.txt" || fail "missing X-Content-Type-Options: nosniff"
grep -qi '^referrer-policy:.*no-referrer' "$TMP_DIR/pass_hdrs.txt" || fail "missing Referrer-Policy: no-referrer"
grep -qi '^content-type:.*text/plain; charset=utf-8' "$TMP_DIR/pass_hdrs.txt" || fail "text/html not neutralized to text/plain; charset=utf-8"

ACTUAL_RAW_BODY="$(cat "$TMP_DIR/pass_body.bin")"
[[ "$ACTUAL_RAW_BODY" == "$EXPECTED_RAW_BODY" ]] || fail "raw response body was mutated"
echo "[smoke] 2/7 PASS"

# ---------------------------------------------------------------------------
# 3. Non-sandbox ingress rate limit triggers 429 + Retry-After
# ---------------------------------------------------------------------------
echo "[smoke] 3/7 verifying non-sandbox ingress rate limit (429 + Retry-After)..."
curl -fsS -b "$COOKIE_JAR" -X POST "${SERVER_URL}/api/v1/endpoints" \
  -H "Content-Type: application/json" \
  -d '{"name":"Smoke RL","slug":"smoke-rl-0001"}' >/dev/null

GOT_429=0
for i in $(seq 1 6); do
  RL_STATUS="$(curl -sS -o /dev/null -D "$TMP_DIR/rl_hdrs_${i}.txt" -w '%{http_code}' \
    -X POST "${SERVER_URL}/in/smoke-rl-0001" -d "ping-${i}")"
  if [[ "$RL_STATUS" == "429" ]]; then
    grep -qi '^retry-after:[[:space:]]*[0-9]' "$TMP_DIR/rl_hdrs_${i}.txt" || fail "429 missing numeric Retry-After"
    GOT_429=1
    break
  fi
done
[[ "$GOT_429" == "1" ]] || fail "non-sandbox ingress never triggered 429"
echo "[smoke] 3/7 PASS"

# ---------------------------------------------------------------------------
# 4. Opt-in hmac_enforce=true rejects unsigned (401) and accepts valid sig (200)
# ---------------------------------------------------------------------------
echo "[smoke] 4/7 verifying hmac_enforce=true (401 unsigned, 200 validly signed)..."
HMAC_SECRET="whsec_smoke_github_secret_42"
EP3_JSON="$(curl -fsS -b "$COOKIE_JAR" -X POST "${SERVER_URL}/api/v1/endpoints" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"Smoke HMAC\",\"slug\":\"smoke-hmac-01\",\"hmac_provider\":\"github\",\"hmac_secret\":\"${HMAC_SECRET}\",\"hmac_enforce\":true}")"
EP3_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<< "$EP3_JSON")"

HOOKTAP_CONFIG="$CLI_CFG" "$TMP_DIR/hooktap" connect "$RECEIVER_PORT" \
  --endpoint smoke-hmac-01 --server "$SERVER_URL" >"$TMP_DIR/cli2.log" 2>&1 &
PIDS+=("$!")
wait_tunnel_online "$EP3_ID" || fail "CLI tunnel for smoke-hmac-01 did not come online"

HMAC_BODY='{"event":"push","ok":true}'
UNSIGNED_STATUS="$(curl -sS -o "$TMP_DIR/hmac_unsigned.txt" -w '%{http_code}' \
  -X POST "${SERVER_URL}/in/smoke-hmac-01" \
  -H "Content-Type: application/json" --data-binary "$HMAC_BODY")"
[[ "$UNSIGNED_STATUS" == "401" ]] || fail "expected 401 for unsigned request on hmac_enforce=true, got $UNSIGNED_STATUS"

GH_SIG="$(python3 - "$HMAC_SECRET" "$HMAC_BODY" <<'PY'
import hashlib, hmac, sys
sec, body = sys.argv[1].encode(), sys.argv[2].encode()
print("sha256=" + hmac.new(sec, body, hashlib.sha256).hexdigest())
PY
)"
SIGNED_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' \
  -X POST "${SERVER_URL}/in/smoke-hmac-01" \
  -H "Content-Type: application/json" \
  -H "X-Hub-Signature-256: ${GH_SIG}" \
  --data-binary "$HMAC_BODY")"
[[ "$SIGNED_STATUS" == "200" ]] || fail "expected 200 for validly signed request, got $SIGNED_STATUS"
echo "[smoke] 4/7 PASS"

# ---------------------------------------------------------------------------
# 5. Sandbox masks Authorization / Cookie / X-Api-Key permanently even with ?unmask=true
# ---------------------------------------------------------------------------
echo "[smoke] 5/7 verifying sandbox permanent ingress header masking..."
SB_JSON="$(curl -fsS -X POST "${SERVER_URL}/api/v1/sandbox")"
SB_SLUG="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["slug"])' <<< "$SB_JSON")"

SB_ING="$(curl -fsS -X POST "${SERVER_URL}/in/${SB_SLUG}" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer smoke_secret_auth_val" \
  -H "Cookie: sid=smoke_secret_cookie_val" \
  -H "X-Api-Key: smoke_secret_apikey_val" \
  -d '{"hello":"sandbox"}')"
SB_EVT_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["event_id"])' <<< "$SB_ING")"

SB_DETAIL="$(curl -fsS "${SERVER_URL}/api/v1/events/${SB_EVT_ID}?unmask=true")"
python3 - "$SB_DETAIL" <<'PY'
import json, sys
raw = sys.argv[1]
for leaked in ("smoke_secret_auth_val", "smoke_secret_cookie_val", "smoke_secret_apikey_val"):
    if leaked in raw:
        sys.exit(f"sandbox ?unmask=true leaked secret: {leaked}")
data = json.loads(raw)
headers = data.get("headers", {})
for h in ("Authorization", "Cookie", "X-Api-Key"):
    if headers.get(h) != ["[MASKED]"]:
        sys.exit(f"expected sandbox header {h} to be ['[MASKED]'], got {headers.get(h)!r}")
PY
echo "[smoke] 5/7 PASS"

# ---------------------------------------------------------------------------
# 6. POST /api/v1/auth/device/start triggers 429 + Retry-After past limit
# ---------------------------------------------------------------------------
echo "[smoke] 6/7 verifying /api/v1/auth/device/start rate limit (429 + Retry-After)..."
GOT_DEV_429=0
for i in $(seq 1 5); do
  DEV_STATUS="$(curl -sS -o /dev/null -D "$TMP_DIR/dev_hdrs_${i}.txt" -w '%{http_code}' \
    -X POST "${SERVER_URL}/api/v1/auth/device/start")"
  if [[ "$DEV_STATUS" == "429" ]]; then
    grep -qi '^retry-after:[[:space:]]*[0-9]' "$TMP_DIR/dev_hdrs_${i}.txt" || fail "device/start 429 missing Retry-After"
    GOT_DEV_429=1
    break
  fi
done
[[ "$GOT_DEV_429" == "1" ]] || fail "POST /api/v1/auth/device/start never triggered 429"
echo "[smoke] 6/7 PASS"

# ---------------------------------------------------------------------------
# 7. Real-Postgres 250-concurrent sandbox cap integration test (exact count == 100)
# ---------------------------------------------------------------------------
echo "[smoke] 7/7 running 250-concurrent Postgres sandbox cap integration test..."
(cd "$REPO_ROOT" && INTEGRATION_DATABASE_URL="$PG_DSN" \
  go test -v -race -count=1 -tags=integration -run TestIngressSandboxAtomicCap250ConcurrentPostgres \
  ./services/server/internal/ingress)
echo "[smoke] 7/7 PASS"

echo "[smoke] ALL 7 SECURITY SMOKE CHECKS PASSED!"
