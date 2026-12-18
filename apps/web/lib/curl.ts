import { resolvePublicURL, type Endpoint, type EventDetail } from "./api.ts";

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

const CONTROL_CHARS_EXCEPT_LF_TAB = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/;
const ALL_CONTROL_CHARS = /[\x00-\x1f\x7f-\x9f]/g;

/** POSIX single-quote shell escaping: ' -> '\'' */
export function shellEscape(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function stripControlChars(value: string): string {
  return value.replace(ALL_CONTROL_CHARS, "");
}

function encodeUTF8Base64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Generates a runnable POSIX curl command for a captured webhook event.
 * Omits Host, Content-Length, and RFC 9110 hop-by-hop headers (plus Connection-nominated headers),
 * disables URL globbing (-g), strips terminal control characters from metadata/headers, and
 * uses base64 piping whenever payloads are binary or contain NUL/control characters.
 */
export function buildCurlCommand(endpoint: Endpoint, event: EventDetail): string {
  const base = stripControlChars(resolvePublicURL(endpoint.ingress_url)).replace(/\/+$/, "");
  const cleanSubpath = stripControlChars(event.subpath || "");
  const subpath = cleanSubpath
    ? cleanSubpath.startsWith("/")
      ? cleanSubpath
      : `/${cleanSubpath}`
    : "";
  const cleanQuery = stripControlChars(event.query_string || "");
  const query = cleanQuery ? `?${cleanQuery}` : "";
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
    const cleanKey = stripControlChars(k).trim();
    const lower = cleanKey.toLowerCase();
    // Guard against empty keys and curl's `-H @filename` file-reading syntax.
    if (!cleanKey || cleanKey.startsWith("@") || OMIT_HEADERS.has(lower) || dynamicHop.has(lower)) {
      continue;
    }
    for (const v of vals) {
      headerLines.push(`  -H ${shellEscape(`${cleanKey}: ${stripControlChars(v)}`)}`);
    }
  }

  const method = (stripControlChars(event.method || "POST").trim() || "POST").toUpperCase();
  const bodyHasControl = Boolean(event.body && CONTROL_CHARS_EXCEPT_LF_TAB.test(event.body));

  if ((event.is_binary || bodyHasControl) && (event.body_b64 || event.body)) {
    const b64 = stripControlChars(event.body_b64 || encodeUTF8Base64(event.body));
    const curlParts = [
      `printf '%s' ${shellEscape(b64)} | base64 -d | curl -g -X ${shellEscape(method)} ${shellEscape(fullURL)}`,
      ...headerLines,
      `  --data-binary @-`,
    ];
    return curlParts.join(" \\\n");
  }

  const parts = [`curl -g -X ${shellEscape(method)} ${shellEscape(fullURL)}`, ...headerLines];
  if (event.body && event.body.length > 0) {
    parts.push(`  --data-raw ${shellEscape(event.body)}`);
  }
  return parts.join(" \\\n");
}
