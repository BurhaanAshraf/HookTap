import type { Endpoint, EventDetail } from "./api";

const OMIT_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

/** POSIX single-quote shell escaping: ' -> '\'' */
export function shellEscape(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * Generates a runnable POSIX curl command for a captured webhook event.
 * Omits Host, Content-Length, and RFC 9110 hop-by-hop headers (plus Connection-nominated headers).
 */
export function buildCurlCommand(endpoint: Endpoint, event: EventDetail): string {
  const base = endpoint.ingress_url.replace(/\/+$/, "");
  const subpath = event.subpath
    ? event.subpath.startsWith("/")
      ? event.subpath
      : `/${event.subpath}`
    : "";
  const query = event.query_string ? `?${event.query_string}` : "";
  const fullURL = `${base}${subpath}${query}`;

  const dynamicHop = new Set<string>();
  for (const [k, vals] of Object.entries(event.headers)) {
    if (k.toLowerCase() !== "connection") continue;
    for (const v of vals) {
      for (const token of v.split(",")) {
        const trimmed = token.trim().toLowerCase();
        if (trimmed) dynamicHop.add(trimmed);
      }
    }
  }

  const headerLines: string[] = [];
  for (const [k, vals] of Object.entries(event.headers).sort(([a], [b]) => a.localeCompare(b))) {
    const lower = k.toLowerCase();
    if (OMIT_HEADERS.has(lower) || dynamicHop.has(lower)) continue;
    for (const v of vals) {
      headerLines.push(`  -H ${shellEscape(`${k}: ${v}`)}`);
    }
  }

  const method = (event.method || "POST").toUpperCase();

  if (event.is_binary && event.body_b64) {
    const curlParts = [
      `printf '%s' ${shellEscape(event.body_b64)} | base64 -d | curl -X ${shellEscape(method)} ${shellEscape(fullURL)}`,
      ...headerLines,
      `  --data-binary @-`,
    ];
    return curlParts.join(" \\\n");
  }

  const parts = [`curl -X ${shellEscape(method)} ${shellEscape(fullURL)}`, ...headerLines];
  if (event.body && event.body.length > 0) {
    parts.push(`  --data-raw ${shellEscape(event.body)}`);
  }
  return parts.join(" \\\n");
}
