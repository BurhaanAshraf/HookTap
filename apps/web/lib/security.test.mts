import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import {
  resolveApiBaseUrl,
  resolvePublicURL,
  type Endpoint,
  type EventDetail,
} from "./api.ts";
import { buildCurlCommand, shellEscape } from "./curl.ts";
import {
  MAX_DIFF_BYTES,
  MAX_DIFF_CELLS,
  MAX_DIFF_LINES,
  computeHeaderDiff,
  computeLineDiff,
} from "./diff.ts";

const sampleEndpoint: Endpoint = {
  id: "ep-1",
  slug: "stripe-dev",
  name: "Stripe Dev",
  ingress_url: "http://localhost:8081/in/stripe-dev",
  is_sandbox: false,
  tunnel_online: true,
  buffered_count: 0,
  offline_status_code: 202,
  hmac_provider: "stripe",
  has_hmac_secret: true,
  hmac_enforce: false,
  redact_json_paths: [],
  masked_headers: ["authorization"],
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
};

function makeEvent(overrides: Partial<EventDetail> = {}): EventDetail {
  return {
    id: "ev-1",
    endpoint_id: "ep-1",
    method: "POST",
    subpath: "/webhook",
    query_string: "",
    headers: { "Content-Type": ["application/json"] },
    masked_headers: [],
    body: '{"ok":true}',
    body_b64: Buffer.from('{"ok":true}').toString("base64"),
    is_binary: false,
    body_size_bytes: 11,
    content_type: "application/json",
    source_ip: "127.0.0.1",
    hmac_verified: true,
    is_redacted: false,
    delivery_state: "delivered",
    received_at: "2026-01-01T00:00:00Z",
    expires_at: "2026-01-08T00:00:00Z",
    ...overrides,
  };
}

test("shellEscape prevents POSIX command injection across hostile metacharacters", () => {
  const hostile = [
    `'; rm -rf /; echo '`,
    `$(whoami)`,
    "`id`",
    `<script>alert(1)</script>`,
    `$HOME\n; id`,
    `foo'bar"baz\\qux`,
  ];

  for (const input of hostile) {
    const escaped = shellEscape(input);
    // Must pass POSIX sh syntax check AND round-trip verbatim through `printf '%s'` with zero execution.
    const out = execFileSync("sh", ["-c", `printf '%s' ${escaped}`], { encoding: "utf8" });
    assert.equal(out, input, `POSIX round-trip mismatch for ${JSON.stringify(input)}`);
  }
});

test("buildCurlCommand neutralizes command injection, NUL bytes, ANSI/OSC escapes, globbing, and @file headers", () => {
  const hostileBody = `{"xss":"<script>alert(1)</script>","cmd":"$(touch /tmp/pwned)\`id\`'\\n\\r\x1b]52;c;ZWFzdGVy\x07\x00tail"}`;
  const ev = makeEvent({
    method: "POST",
    subpath: `/hook/$(whoami)/'quote'/[1-1000]/{a,b}\x1b[31m`,
    query_string: "k=';id;&x=`uname`",
    headers: {
      "Content-Type": ["application/json"],
      "X-Evil": ["$(id) `whoami` 'quote' \r\n\x1b]52;c;abc\x07"],
      "@/etc/passwd": ["should-be-dropped"],
      Connection: ["X-Secret-Hop, keep-alive"],
      "X-Secret-Hop": ["must-not-appear"],
      "Content-Length": ["999"],
      Host: ["spoofed.example.com"],
    },
    body: hostileBody,
    body_b64: Buffer.from(hostileBody, "utf8").toString("base64"),
    is_binary: false,
  });

  const cmd = buildCurlCommand(sampleEndpoint, ev);

  // Valid POSIX shell syntax
  execFileSync("sh", ["-n", "-c", cmd]);

  // Must include -g (--globoff) so curl does not expand [1-1000] or {a,b}
  assert.match(cmd, /\bcurl -g\b/, "expected curl -g (--globoff)");

  // Must NOT contain raw NUL, ESC (\x1b), BEL (\x07), or CR (\r) that could truncate argv or spoof terminal display
  assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(cmd), false, `control chars leaked into cURL command: ${JSON.stringify(cmd)}`);

  // Must use base64 binary piping when body contains NUL/control characters
  assert.match(cmd, /base64 -d \| curl -g/, "expected base64 pipeline for NUL/control-byte body");
  assert.match(cmd, /--data-binary @-/);

  // Hop-by-hop, Connection-nominated, Host, Content-Length, and @-leading headers must be omitted
  assert.equal(cmd.includes("X-Secret-Hop"), false, "Connection-nominated header leaked");
  assert.equal(cmd.includes("Content-Length"), false, "Content-Length leaked");
  assert.equal(cmd.includes("spoofed.example.com"), false, "Host header leaked");
  assert.equal(cmd.includes("@/etc/passwd"), false, "@-prefixed header name leaked");
});

test("computeLineDiff enforces 256 KiB, 2000 line, and 2,000,000 cell caps cleanly", () => {
  // Exact 256 KiB passes; 256 KiB + 1 falls back to tooLarge
  const exactBytes = "a".repeat(MAX_DIFF_BYTES);
  const okBytes = computeLineDiff(exactBytes, exactBytes);
  assert.equal(okBytes.tooLarge, false);
  assert.equal(okBytes.rows.length, 1);

  const overBytes = computeLineDiff("a".repeat(MAX_DIFF_BYTES + 1), "a");
  assert.equal(overBytes.tooLarge, true);

  // Exact 2000 lines (with 1 line on right so cells = 2000 <= MAX_DIFF_CELLS) passes; 2001 lines triggers tooLarge
  const lines2000 = Array.from({ length: MAX_DIFF_LINES }, (_, i) => `l${i}`).join("\n");
  const okLines = computeLineDiff(lines2000, "l0");
  assert.equal(okLines.tooLarge, false);

  const lines2001 = Array.from({ length: MAX_DIFF_LINES + 1 }, (_, i) => `l${i}`).join("\n");
  const overLines = computeLineDiff(lines2001, "l0");
  assert.equal(overLines.tooLarge, true);

  // Cell cap: 1500 x 1500 = 2,250,000 > MAX_DIFF_CELLS (2,000,000) -> tooLarge
  const lines1500 = Array.from({ length: 1500 }, (_, i) => `row-${i}`).join("\n");
  assert.ok(1500 * 1500 > MAX_DIFF_CELLS);
  const overCells = computeLineDiff(lines1500, lines1500);
  assert.equal(overCells.tooLarge, true);

  // Header diff handles case-insensitive header keys cleanly
  const hDiff = computeHeaderDiff(
    { "Content-Type": ["application/json"], "X-Old": ["1"] },
    { "content-type": ["text/plain"], "X-New": ["2"] }
  );
  assert.deepEqual(
    hDiff.map((h) => [h.name.toLowerCase(), h.status]),
    [
      ["content-type", "changed"],
      ["x-new", "added"],
      ["x-old", "removed"],
    ]
  );
});

test("resolveApiBaseUrl and resolvePublicURL support same-origin production and local dev", () => {
  // Explicit empty string selects same-origin relative /api/... requests (never falls back to :8080)
  assert.equal(resolveApiBaseUrl(""), "");
  assert.equal(resolveApiBaseUrl("   "), "");
  // Unset env var falls back to local dev default
  assert.equal(resolveApiBaseUrl(undefined), "http://localhost:8080");
  // Explicit URL strips trailing slashes
  assert.equal(resolveApiBaseUrl("http://localhost:8081/"), "http://localhost:8081");
  assert.equal(resolveApiBaseUrl("https://hooktap.duckdns.org///"), "https://hooktap.duckdns.org");

  // Public display / cURL URL resolution
  assert.equal(
    resolvePublicURL("/in/stripe-dev", "https://hooktap.duckdns.org"),
    "https://hooktap.duckdns.org/in/stripe-dev"
  );
  assert.equal(
    resolvePublicURL("https://hooktap.duckdns.org/in/stripe-dev", "https://other.example"),
    "https://hooktap.duckdns.org/in/stripe-dev"
  );
  assert.equal(
    resolvePublicURL("http://localhost:8081/in/stripe-dev", "http://localhost:3000"),
    "http://localhost:8081/in/stripe-dev"
  );
});
