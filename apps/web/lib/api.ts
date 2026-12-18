export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "") || "http://localhost:8080";

export interface AuthUser {
  id: string;
  github_id: number;
  github_handle: string;
  avatar_url: string;
  created_at: string;
  updated_at: string;
}

export interface Endpoint {
  id: string;
  slug: string;
  name: string;
  ingress_url: string;
  is_sandbox: boolean;
  offline_status_code: 202 | 503;
  hmac_provider: "none" | "github" | "stripe" | "razorpay" | "generic";
  hmac_header_name?: string;
  has_hmac_secret: boolean;
  redact_json_paths: string[];
  masked_headers: string[];
  expires_at?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateEndpointPayload {
  name: string;
  slug?: string;
  offline_status_code?: 202 | 503;
  hmac_provider?: "none" | "github" | "stripe" | "razorpay" | "generic";
  hmac_header_name?: string;
  hmac_secret?: string;
}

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

export function getGitHubLoginURL(nextPath = "/dashboard"): string {
  const qs = new URLSearchParams({ next: nextPath });
  return `${API_BASE_URL}/api/v1/auth/github/login?${qs.toString()}`;
}

export async function getMe(): Promise<AuthUser | null> {
  const res = await fetch(`${API_BASE_URL}/api/v1/auth/me`, {
    credentials: "include",
  });
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  return data.user ?? null;
}

export async function logout(): Promise<void> {
  await fetch(`${API_BASE_URL}/api/v1/auth/logout`, {
    method: "POST",
    credentials: "include",
  });
}

export async function approveDeviceCode(userCode: string, name = "cli"): Promise<{ status: string; user_code: string }> {
  const res = await fetch(`${API_BASE_URL}/api/v1/auth/device/approve`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_code: userCode, name }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export async function listEndpoints(): Promise<Endpoint[]> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints`, {
    credentials: "include",
  });
  if (res.status === 401) {
    throw new Error("UNAUTHORIZED");
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  const data = await res.json();
  return data.endpoints ?? [];
}

export async function createEndpoint(payload: CreateEndpointPayload): Promise<Endpoint> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export async function deleteEndpoint(id: string): Promise<void> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints/${id}`, {
    method: "DELETE",
    credentials: "include",
  });
  if (!res.ok && res.status !== 204) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.error || `HTTP ${res.status}`);
  }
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

  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints/${endpointId}/events${suffix}`, {
    credentials: "include",
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch events (HTTP ${res.status})`);
  }
  return res.json();
}

export async function getEventDetail(eventId: string): Promise<EventDetail> {
  const res = await fetch(`${API_BASE_URL}/api/v1/events/${eventId}`, {
    credentials: "include",
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch event detail (HTTP ${res.status})`);
  }
  return res.json();
}

export function getStreamURL(endpointId: string): string {
  return `${API_BASE_URL}/api/v1/endpoints/${endpointId}/stream`;
}
