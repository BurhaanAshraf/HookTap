export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "") || "http://localhost:8080";

export interface SandboxEndpoint {
  id: string;
  slug: string;
  name: string;
  is_sandbox: boolean;
  ingress_url: string;
  expires_at: string;
  masked_headers: string[];
}

export interface EventSummary {
  id: string;
  endpoint_id: string;
  method: string;
  subpath: string;
  query_string: string;
  body_size_bytes: number;
  content_type: string;
  source_ip: string;
  hmac_verified: boolean | null;
  is_redacted: boolean;
  delivery_state: string;
  received_at: string;
}

export interface EventDetail extends EventSummary {
  headers: Record<string, string[]>;
  masked_headers: string[];
  body: string;
  body_b64: string;
  is_binary: boolean;
  expires_at: string;
}

export async function createSandbox(): Promise<SandboxEndpoint> {
  const res = await fetch(`${API_BASE_URL}/api/v1/sandbox`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: "Failed to create sandbox" }));
    throw new Error(err.error || `HTTP ${res.status}`);
  }
  return res.json();
}

export async function listEndpointEvents(
  endpointId: string,
  params?: { method?: string; q?: string; limit?: number; offset?: number }
): Promise<{ events: EventSummary[]; total: number }> {
  const qs = new URLSearchParams();
  if (params?.method) qs.set("method", params.method);
  if (params?.q) qs.set("q", params.q);
  if (params?.limit) qs.set("limit", String(params.limit));
  if (params?.offset) qs.set("offset", String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";

  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints/${endpointId}/events${suffix}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch events (HTTP ${res.status})`);
  }
  return res.json();
}

export async function getEventDetail(eventId: string): Promise<EventDetail> {
  const res = await fetch(`${API_BASE_URL}/api/v1/events/${eventId}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch event detail (HTTP ${res.status})`);
  }
  return res.json();
}

export function getStreamURL(endpointId: string): string {
  return `${API_BASE_URL}/api/v1/endpoints/${endpointId}/stream`;
}
