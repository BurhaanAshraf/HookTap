export function resolveApiBaseUrl(raw: string | undefined): string {
  // An explicitly empty NEXT_PUBLIC_API_URL="" selects same-origin relative /api/... requests
  // behind a reverse proxy (e.g. Caddy); only unset (undefined) falls back to local dev :8080.
  if (raw === undefined) {
    return "http://localhost:8080";
  }
  return raw.trim().replace(/\/+$/, "");
}

export const API_BASE_URL = resolveApiBaseUrl(process.env.NEXT_PUBLIC_API_URL);

/**
 * Resolves a server-returned display/cURL URL: absolute http(s) URLs pass through unchanged,
 * while root-relative paths (e.g. "/in/slug") resolve against window.location.origin in the browser.
 */
export function resolvePublicURL(raw: string, browserOrigin?: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/")) {
    return trimmed;
  }
  const origin =
    browserOrigin !== undefined
      ? browserOrigin.replace(/\/+$/, "")
      : typeof window !== "undefined" && window.location?.origin
        ? window.location.origin.replace(/\/+$/, "")
        : "";
  return origin ? `${origin}${trimmed}` : trimmed;
}

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code = "") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export interface AuthUser {
  id: string;
  github_id: number;
  github_handle: string;
  avatar_url: string;
  created_at: string;
  updated_at: string;
}

export type HMACProvider = "none" | "github" | "stripe" | "razorpay" | "generic";

export interface Endpoint {
  id: string;
  slug: string;
  name: string;
  ingress_url: string;
  is_sandbox: boolean;
  tunnel_online: boolean;
  buffered_count: number;
  offline_status_code: 202 | 503;
  hmac_provider: HMACProvider;
  hmac_header_name?: string;
  has_hmac_secret: boolean;
  hmac_enforce: boolean;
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
  hmac_provider?: HMACProvider;
  hmac_header_name?: string;
  hmac_secret?: string;
  hmac_enforce?: boolean;
}

export interface UpdateEndpointPayload {
  name?: string;
  offline_status_code?: 202 | 503;
  hmac_provider?: HMACProvider;
  hmac_header_name?: string;
  hmac_secret?: string;
  hmac_enforce?: boolean;
  redact_json_paths?: string[];
  masked_headers?: string[];
}

export type PatchEndpointInput = UpdateEndpointPayload;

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

export interface DeliveryAttempt {
  id: string;
  event_id: string;
  endpoint_id: string;
  trigger_type: string;
  status: string;
  response_status_code?: number;
  response_headers?: Record<string, string[]>;
  response_body: string;
  response_body_b64: string;
  is_binary: boolean;
  duration_ms: number;
  error_message?: string;
  attempted_at: string;
}

export interface ReplayPayload {
  edited_body?: string;
  edited_body_b64?: string;
  edited_headers?: Record<string, string[]>;
  resign_with_secret?: boolean;
}

export function getGitHubLoginURL(nextPath = "/dashboard"): string {
  const qs = new URLSearchParams({ next: nextPath });
  return `${API_BASE_URL}/api/v1/auth/github/login?${qs.toString()}`;
}

async function parseError(res: Response, fallback: string): Promise<ApiError> {
  const data = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
  const code = typeof data.error === "string" ? data.error : "";
  const msg = data.message || data.error || fallback;
  return new ApiError(msg, res.status, code);
}

export async function getMe(): Promise<AuthUser | null> {
  const res = await fetch(`${API_BASE_URL}/api/v1/auth/me`, {
    credentials: "include",
  });
  if (res.status === 401) return null;
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  const data = await res.json();
  return data.user ?? null;
}

export async function logout(): Promise<void> {
  await fetch(`${API_BASE_URL}/api/v1/auth/logout`, {
    method: "POST",
    credentials: "include",
  });
}

export async function approveDeviceCode(
  userCode: string,
  tokenName = ""
): Promise<{ status: string; user_code: string; token_name?: string }> {
  const payload: { user_code: string; token_name?: string } = { user_code: userCode };
  if (tokenName.trim() !== "") {
    payload.token_name = tokenName.trim();
  }
  const res = await fetch(`${API_BASE_URL}/api/v1/auth/device/approve`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  return res.json();
}

export async function denyDeviceCode(
  userCode: string
): Promise<{ status: string; user_code: string }> {
  const res = await fetch(`${API_BASE_URL}/api/v1/auth/device/deny`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_code: userCode }),
  });
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  return res.json();
}

export async function listEndpoints(): Promise<Endpoint[]> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints`, {
    credentials: "include",
  });
  if (res.status === 401) {
    throw new ApiError("UNAUTHORIZED", 401, "UNAUTHORIZED");
  }
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  const data = await res.json();
  return data.endpoints ?? [];
}

export async function getEndpoint(id: string, signal?: AbortSignal): Promise<Endpoint> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints/${encodeURIComponent(id)}`, {
    credentials: "include",
    signal,
  });
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  return res.json();
}

export async function createEndpoint(payload: CreateEndpointPayload): Promise<Endpoint> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  return res.json();
}

export async function updateEndpoint(
  id: string,
  payload: UpdateEndpointPayload
): Promise<Endpoint> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints/${encodeURIComponent(id)}`, {
    method: "PATCH",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  return res.json();
}

export async function deleteEndpoint(id: string): Promise<void> {
  const res = await fetch(`${API_BASE_URL}/api/v1/endpoints/${encodeURIComponent(id)}`, {
    method: "DELETE",
    credentials: "include",
  });
  if (!res.ok && res.status !== 204) throw await parseError(res, `HTTP ${res.status}`);
}

export async function createSandbox(): Promise<SandboxEndpoint> {
  const res = await fetch(`${API_BASE_URL}/api/v1/sandbox`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
  });
  if (!res.ok) throw await parseError(res, `HTTP ${res.status}`);
  return res.json();
}

export interface ListEventsParams {
  method?: string;
  delivery_state?: string;
  hmac_verified?: "true" | "false" | "";
  q?: string;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

export async function listEndpointEvents(
  endpointId: string,
  params?: ListEventsParams
): Promise<{ events: EventSummary[]; total: number }> {
  const qs = new URLSearchParams();
  if (params?.method) qs.set("method", params.method);
  if (params?.delivery_state) qs.set("delivery_state", params.delivery_state);
  if (params?.hmac_verified) qs.set("hmac_verified", params.hmac_verified);
  if (params?.q) qs.set("q", params.q);
  if (params?.limit) qs.set("limit", String(params.limit));
  if (params?.offset) qs.set("offset", String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";

  const res = await fetch(
    `${API_BASE_URL}/api/v1/endpoints/${encodeURIComponent(endpointId)}/events${suffix}`,
    {
      credentials: "include",
      signal: params?.signal,
    }
  );
  if (!res.ok) throw await parseError(res, `Failed to fetch events (HTTP ${res.status})`);
  return res.json();
}

export async function getEventDetail(
  eventId: string,
  options?: { unmask?: boolean; signal?: AbortSignal }
): Promise<EventDetail> {
  const suffix = options?.unmask ? "?unmask=true" : "";
  const res = await fetch(`${API_BASE_URL}/api/v1/events/${encodeURIComponent(eventId)}${suffix}`, {
    credentials: "include",
    signal: options?.signal,
  });
  if (!res.ok) throw await parseError(res, `Failed to fetch event detail (HTTP ${res.status})`);
  return res.json();
}

export async function listEventAttempts(
  eventId: string,
  signal?: AbortSignal
): Promise<DeliveryAttempt[]> {
  const res = await fetch(`${API_BASE_URL}/api/v1/events/${encodeURIComponent(eventId)}/attempts`, {
    credentials: "include",
    signal,
  });
  if (!res.ok) throw await parseError(res, `Failed to fetch attempts (HTTP ${res.status})`);
  const data = await res.json();
  return data.attempts ?? [];
}

export async function replayEvent(
  eventId: string,
  payload?: ReplayPayload,
  signal?: AbortSignal
): Promise<DeliveryAttempt> {
  const hasPayload = payload !== undefined;
  const res = await fetch(`${API_BASE_URL}/api/v1/events/${encodeURIComponent(eventId)}/replay`, {
    method: "POST",
    credentials: "include",
    headers: hasPayload ? { "Content-Type": "application/json" } : undefined,
    body: hasPayload ? JSON.stringify(payload) : undefined,
    signal,
  });
  if (!res.ok) throw await parseError(res, `Replay failed (HTTP ${res.status})`);
  const data = (await res.json()) as { attempt: DeliveryAttempt };
  return data.attempt;
}

export function getStreamURL(endpointId: string): string {
  return `${API_BASE_URL}/api/v1/endpoints/${encodeURIComponent(endpointId)}/stream`;
}

export type JobStatus = "queued" | "scheduled" | "running" | "completed" | "failed";

export interface ScheduleReplayResponse {
  job_id: string;
  status: JobStatus;
  mode: string;
  event_id: string;
  endpoint_id: string;
  delay_sec: number;
  scheduled_at: string;
  external_job_id?: string;
}

export interface BulkReplayResponse {
  job_id: string;
  status: JobStatus;
  mode: string;
  endpoint_id: string;
  count: number;
  scheduled_at: string;
  external_job_id?: string;
}

export interface BurstStartResponse {
  job_id: string;
  status: JobStatus;
  mode: string;
  event_id: string;
  endpoint_id: string;
  count: number;
  concurrency: number;
  scheduled_at: string;
  external_job_id?: string;
}

export interface ReplayJobSummary {
  job_id: string;
  trigger_type: string;
  requested: number;
  dispatched: number;
  succeeded: number;
  http_error: number;
  timeout: number;
  tunnel_offline: number;
  network_error: number;
  skipped_duplicate: number;
  skipped_not_found: number;
  skipped_offline: number;
  total_duration_ms: number;
}

export interface BurstJobSummary {
  job_id: string;
  event_id: string;
  endpoint_id: string;
  requested: number;
  concurrency: number;
  dispatched: number;
  succeeded: number;
  http_error: number;
  timeout: number;
  tunnel_offline: number;
  network_error: number;
  skipped_offline: number;
  status_counts: Record<string, number>;
  min_latency_ms: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  max_latency_ms: number;
  total_duration_ms: number;
}

export interface JobStatusResponse<TSummary = ReplayJobSummary | BurstJobSummary> {
  job_id: string;
  type: string;
  mode?: string;
  endpoint_id?: string;
  event_id?: string;
  status: JobStatus;
  scheduled_at: string;
  started_at?: string;
  completed_at?: string;
  summary?: TSummary;
  error?: string;
}

export async function scheduleReplay(
  eventId: string,
  delaySec: number,
  signal?: AbortSignal
): Promise<ScheduleReplayResponse> {
  const res = await fetch(
    `${API_BASE_URL}/api/v1/events/${encodeURIComponent(eventId)}/schedule-replay`,
    {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ delay_sec: delaySec }),
      signal,
    }
  );
  if (!res.ok) throw await parseError(res, `Failed to schedule replay (HTTP ${res.status})`);
  return res.json();
}

export async function bulkReplay(
  endpointId: string,
  eventIds: string[],
  signal?: AbortSignal
): Promise<BulkReplayResponse> {
  const res = await fetch(
    `${API_BASE_URL}/api/v1/endpoints/${encodeURIComponent(endpointId)}/bulk-replay`,
    {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event_ids: eventIds }),
      signal,
    }
  );
  if (!res.ok) throw await parseError(res, `Failed to start bulk replay (HTTP ${res.status})`);
  return res.json();
}

export async function startBurstTest(
  eventId: string,
  count: number,
  concurrency: number,
  signal?: AbortSignal
): Promise<BurstStartResponse> {
  const res = await fetch(`${API_BASE_URL}/api/v1/events/${encodeURIComponent(eventId)}/burst`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ count, concurrency }),
    signal,
  });
  if (!res.ok) throw await parseError(res, `Failed to start burst test (HTTP ${res.status})`);
  return res.json();
}

export async function getJobStatus<TSummary = ReplayJobSummary | BurstJobSummary>(
  jobId: string,
  signal?: AbortSignal
): Promise<JobStatusResponse<TSummary>> {
  const res = await fetch(`${API_BASE_URL}/api/v1/jobs/${encodeURIComponent(jobId)}`, {
    credentials: "include",
    signal,
  });
  if (!res.ok) throw await parseError(res, `Failed to fetch job status (HTTP ${res.status})`);
  return res.json();
}
