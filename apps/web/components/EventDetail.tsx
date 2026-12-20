"use client";

import { useMemo, useState } from "react";
import {
  updateEndpoint,
  type DeliveryAttempt,
  type Endpoint,
  type EventDetail as EventDetailModel,
  type HMACProvider,
  type UpdateEndpointPayload,
} from "@/lib/api";
import { prettyPrintIfJSON } from "@/lib/diff";
import { canEnableHmacEnforce, resolveEffectiveHmacSecret } from "@/lib/hmac-enforce";
import CurlBox from "./CurlBox";
import DiffViewer from "./DiffViewer";
import HmacEnforceToggle from "./HmacEnforceToggle";

export type InspectorTab = "request" | "attempts" | "settings";

interface EventDetailProps {
  endpoint: Endpoint;
  event: EventDetailModel | null;
  detailLoading: boolean;
  attempts: DeliveryAttempt[];
  attemptsLoading: boolean;
  activeTab: InspectorTab;
  unmaskHeaders: boolean;
  replaying: boolean;
  replayError: string | null;
  replayOffline: boolean;
  replayNotice: string | null;
  onTabChange: (tab: InspectorTab) => void;
  onToggleUnmask: () => void;
  onReplay: () => void;
  onOpenResign: () => void;
  onOpenBurst: () => void;
  onEndpointUpdated: (updated: Endpoint) => void;
}

function base64ToHexPreview(b64: string, maxBytes = 1024): { hex: string; truncated: boolean } {
  try {
    const binStr = atob(b64);
    const total = binStr.length;
    const limit = Math.min(total, maxBytes);
    const lines: string[] = [];
    for (let i = 0; i < limit; i += 16) {
      const hexCols: string[] = [];
      let ascii = "";
      for (let j = 0; j < 16; j++) {
        if (i + j < limit) {
          const code = binStr.charCodeAt(i + j);
          hexCols.push(code.toString(16).padStart(2, "0"));
          ascii += code >= 32 && code <= 126 ? String.fromCharCode(code) : ".";
        } else {
          hexCols.push("  ");
        }
      }
      lines.push(`${i.toString(16).padStart(6, "0")}  ${hexCols.join(" ")}  |${ascii}|`);
    }
    return { hex: lines.join("\n"), truncated: total > maxBytes };
  } catch {
    return { hex: "(invalid base64)", truncated: false };
  }
}

function downloadBase64Bytes(b64: string, filename: string) {
  try {
    const binStr = atob(b64);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) {
      bytes[i] = binStr.charCodeAt(i);
    }
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // ignore decode errors
  }
}

function renderHighlightedJSON(raw: string) {
  const formatted = prettyPrintIfJSON(raw);
  // Highlight only when valid JSON and reasonably sized to keep DOM fast.
  if (formatted.length > 100_000) {
    return <span>{formatted}</span>;
  }
  try {
    JSON.parse(raw);
  } catch {
    return <span>{raw || "(empty body)"}</span>;
  }

  const tokenRegex =
    /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g;
  const nodes: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let key = 0;

  while ((match = tokenRegex.exec(formatted)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(formatted.slice(lastIndex, match.index));
    }
    const tok = match[0];
    let cls = "text-amber-300";
    if (tok.startsWith('"')) {
      cls = tok.endsWith(":") ? "text-sky-300" : "text-emerald-300";
    } else if (tok === "true" || tok === "false") {
      cls = "text-violet-300";
    } else if (tok === "null") {
      cls = "text-zinc-500";
    }
    nodes.push(
      <span key={key++} className={cls}>
        {tok}
      </span>
    );
    lastIndex = match.index + tok.length;
  }
  if (lastIndex < formatted.length) {
    nodes.push(formatted.slice(lastIndex));
  }
  return nodes;
}

function SettingsForm({
  endpoint,
  onSaved,
}: {
  endpoint: Endpoint;
  onSaved: (updated: Endpoint) => void;
}) {
  const [name, setName] = useState(endpoint.name);
  const [offlineCode, setOfflineCode] = useState<202 | 503>(endpoint.offline_status_code);
  const [hmacProvider, setHmacProvider] = useState<HMACProvider>(endpoint.hmac_provider);
  const [hmacHeaderName, setHmacHeaderName] = useState(endpoint.hmac_header_name ?? "");
  const [hmacSecret, setHmacSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [hmacEnforce, setHmacEnforce] = useState(endpoint.hmac_enforce);
  const [maskedText, setMaskedText] = useState(endpoint.masked_headers.join(", "));
  const [redactText, setRedactText] = useState(endpoint.redact_json_paths.join("\n"));
  const [saving, setSaving] = useState(false);
  const [saveErr, setSaveErr] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const hasEffectiveSecret = resolveEffectiveHmacSecret(
    endpoint.has_hmac_secret,
    hmacSecret,
    clearSecret
  );
  const effectiveEnforce = canEnableHmacEnforce(hmacProvider, hasEffectiveSecret) && hmacEnforce;

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSaveErr(null);
    setSavedMsg(null);
    try {
      const payload: UpdateEndpointPayload = {
        name: name.trim(),
        offline_status_code: offlineCode,
        hmac_provider: hmacProvider,
        hmac_header_name: hmacProvider === "generic" ? hmacHeaderName.trim() : "",
        hmac_enforce: effectiveEnforce,
        masked_headers: maskedText
          .split(/[,\n]/)
          .map((s) => s.trim())
          .filter(Boolean),
        redact_json_paths: redactText
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean),
      };
      if (clearSecret) {
        payload.hmac_secret = "";
      } else if (hmacSecret !== "") {
        payload.hmac_secret = hmacSecret;
      }

      const updated = await updateEndpoint(endpoint.id, payload);
      setHmacSecret("");
      setClearSecret(false);
      setSavedMsg("Settings saved.");
      onSaved(updated);
    } catch (err) {
      setSaveErr(err instanceof Error ? err.message : "Failed to save settings");
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={handleSave} className="max-w-xl space-y-4 text-xs">
      <div>
        <label className="mb-1 block font-medium text-zinc-400">Endpoint Name</label>
        <input
          type="text"
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100 focus:border-emerald-500 focus:outline-none"
        />
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label className="mb-1 block font-medium text-zinc-400">Offline Status Code</label>
          <select
            value={offlineCode}
            onChange={(e) => setOfflineCode(Number(e.target.value) as 202 | 503)}
            className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100"
          >
            <option value={202}>202 Accepted (Buffer)</option>
            <option value={503}>503 Service Unavailable (Buffer)</option>
          </select>
        </div>

        <div>
          <label className="mb-1 block font-medium text-zinc-400">HMAC Provider</label>
          <select
            value={hmacProvider}
            onChange={(e) => {
              const nextProvider = e.target.value as HMACProvider;
              setHmacProvider(nextProvider);
              if (nextProvider === "none") {
                setHmacEnforce(false);
              }
            }}
            className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100"
          >
            <option value="none">None</option>
            <option value="stripe">Stripe</option>
            <option value="github">GitHub</option>
            <option value="razorpay">Razorpay</option>
            <option value="generic">Generic</option>
          </select>
        </div>
      </div>

      {hmacProvider === "generic" && (
        <div>
          <label className="mb-1 block font-medium text-zinc-400">Generic HMAC Header Name</label>
          <input
            type="text"
            value={hmacHeaderName}
            onChange={(e) => setHmacHeaderName(e.target.value)}
            placeholder="X-Webhook-Signature"
            className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none"
          />
        </div>
      )}

      {hmacProvider !== "none" && (
        <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950/60 p-3">
          <div className="flex items-center justify-between">
            <label className="font-medium text-zinc-300">
              Signing Secret ({endpoint.has_hmac_secret ? "Configured ✓" : "Not set"})
            </label>
            {endpoint.has_hmac_secret && (
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-rose-300">
                <input
                  type="checkbox"
                  checked={clearSecret}
                  onChange={(e) => {
                    setClearSecret(e.target.checked);
                    if (e.target.checked) {
                      setHmacSecret("");
                      setHmacEnforce(false);
                    }
                  }}
                  className="accent-rose-500"
                />
                Clear stored secret
              </label>
            )}
          </div>
          <input
            type="password"
            disabled={clearSecret}
            value={hmacSecret}
            onChange={(e) => {
              const nextVal = e.target.value;
              setHmacSecret(nextVal);
              if (!resolveEffectiveHmacSecret(endpoint.has_hmac_secret, nextVal, clearSecret)) {
                setHmacEnforce(false);
              }
            }}
            placeholder={
              endpoint.has_hmac_secret
                ? "Leave blank to keep existing secret, or paste new secret to rotate"
                : "whsec_..."
            }
            className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none disabled:opacity-50"
          />
        </div>
      )}

      <HmacEnforceToggle
        provider={hmacProvider}
        hasEffectiveSecret={hasEffectiveSecret}
        enforced={hmacEnforce}
        onChange={setHmacEnforce}
      />

      <div>
        <label className="mb-1 block font-medium text-zinc-400">
          Masked Headers (comma-separated, case-insensitive)
        </label>
        <input
          type="text"
          value={maskedText}
          onChange={(e) => setMaskedText(e.target.value)}
          placeholder="authorization, cookie, x-api-key"
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none"
        />
      </div>

      <div>
        <label className="mb-1 block font-medium text-zinc-400">
          JSONPath Redaction Rules (one per line; applied on ingress to JSON payloads)
        </label>
        <textarea
          rows={3}
          value={redactText}
          onChange={(e) => setRedactText(e.target.value)}
          placeholder={"$.card.number\n$.password"}
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none"
        />
      </div>

      {saveErr && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-300">
          {saveErr}
        </div>
      )}
      {savedMsg && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-emerald-300">
          {savedMsg}
        </div>
      )}

      <button
        type="submit"
        disabled={saving}
        className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-60"
      >
        {saving ? "Saving..." : "Save Settings"}
      </button>
    </form>
  );
}

export default function EventDetail({
  endpoint,
  event,
  detailLoading,
  attempts,
  attemptsLoading,
  activeTab,
  unmaskHeaders,
  replaying,
  replayError,
  replayOffline,
  replayNotice,
  onTabChange,
  onToggleUnmask,
  onReplay,
  onOpenResign,
  onOpenBurst,
  onEndpointUpdated,
}: EventDetailProps) {
  const [prettyBody, setPrettyBody] = useState(true);
  const [binaryView, setBinaryView] = useState<"hex" | "base64">("hex");
  const [expandedAttemptId, setExpandedAttemptId] = useState<string | null>(null);

  const maskedSet = useMemo(
    () => new Set((event?.masked_headers ?? []).map((h) => h.toLowerCase())),
    [event]
  );

  const hexPreview = useMemo(() => {
    if (!event?.is_binary || !event.body_b64) return null;
    return base64ToHexPreview(event.body_b64);
  }, [event]);

  const highlightedBody = useMemo(() => {
    if (!event || event.is_binary || !prettyBody) return null;
    return renderHighlightedJSON(event.body);
  }, [event, prettyBody]);

  return (
    <div className="flex h-full flex-col rounded-xl border border-zinc-800 bg-zinc-900/50">
      {/* Tabs & Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 px-4">
        <div className="flex items-center gap-1 text-xs">
          {(
            [
              ["request", "Request"],
              ["attempts", `Attempts & Diff (${attempts.length})`],
              ["settings", "Settings"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => onTabChange(key)}
              className={`cursor-pointer border-b-2 px-3 py-3 font-medium transition ${
                activeTab === key
                  ? "border-emerald-400 text-emerald-300"
                  : "border-transparent text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2 py-2">
          <button
            type="button"
            disabled={!event || replaying}
            onClick={onReplay}
            title="Replay selected event (shortcut: r)"
            className="cursor-pointer rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {replaying ? "Replaying..." : "↻ Replay (r)"}
          </button>
          <button
            type="button"
            disabled={!event}
            onClick={onOpenResign}
            className="cursor-pointer rounded-md border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-zinc-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Edit &amp; Re-Sign
          </button>
          <button
            type="button"
            onClick={onOpenBurst}
            className="cursor-pointer rounded-md border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-zinc-700"
          >
            Bulk / Burst
          </button>
        </div>
      </div>

      {/* Feedback Banners */}
      {(replayError || replayNotice) && (
        <div className="border-b border-zinc-800 px-4 py-2.5 text-xs">
          {replayError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-200">
              <div>{replayError}</div>
              {replayOffline && (
                <code className="mt-1 block rounded bg-zinc-950 px-2 py-1 font-mono text-[11px] text-amber-300">
                  hooktap connect 3000 --endpoint {endpoint.slug}
                </code>
              )}
            </div>
          )}
          {replayNotice && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-emerald-200">
              {replayNotice}
            </div>
          )}
        </div>
      )}

      {/* Tab Body */}
      <div className="flex-1 overflow-y-auto p-4">
        {activeTab === "settings" ? (
          <SettingsForm
            key={`${endpoint.id}:${endpoint.updated_at}`}
            endpoint={endpoint}
            onSaved={onEndpointUpdated}
          />
        ) : !event ? (
          <div className="flex h-64 items-center justify-center text-xs text-zinc-500">
            {detailLoading
              ? "Loading event details..."
              : "Select an event from the left pane to inspect its request, attempts, and diffs."}
          </div>
        ) : activeTab === "request" ? (
          <div className="space-y-5">
            {/* Metadata */}
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 font-mono font-semibold text-zinc-100">
                {event.method}
              </span>
              <code className="rounded bg-zinc-950 px-2 py-0.5 font-mono text-zinc-200">
                {event.subpath || "/"}
                {event.query_string ? `?${event.query_string}` : ""}
              </code>
              <span className="text-zinc-500">• {event.body_size_bytes} bytes</span>
              <span className="text-zinc-500">• IP {event.source_ip || "unknown"}</span>
              {event.hmac_verified === true && (
                <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-medium text-emerald-300">
                  ✓ HMAC Verified
                </span>
              )}
              {event.hmac_verified === false && (
                <span className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-medium text-rose-300">
                  ✕ HMAC Invalid
                </span>
              )}
              <span className="ml-auto font-mono text-[11px] text-zinc-500">ID: {event.id}</span>
            </div>

            {event.is_redacted && (
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                Payload contains redacted JSONPath fields. Use <strong>Edit &amp; Re-Sign</strong>{" "}
                to replace redacted values before replaying.
              </div>
            )}

            {/* Headers with Mask Toggle */}
            <div>
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Headers ({Object.keys(event.headers).length})
                </h3>
                {event.masked_headers.length > 0 &&
                  (endpoint.is_sandbox ? (
                    <span className="text-[11px] text-amber-300/80">
                      Sensitive headers permanently masked at ingress
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={onToggleUnmask}
                      className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2.5 py-0.5 text-[11px] text-zinc-200 hover:bg-zinc-700"
                    >
                      {unmaskHeaders ? "Mask sensitive headers" : "Reveal masked headers"}
                    </button>
                  ))}
              </div>
              <div className="overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950">
                <table className="w-full text-left font-mono text-xs">
                  <tbody className="divide-y divide-zinc-800/70">
                    {Object.entries(event.headers)
                      .sort(([a], [b]) => a.localeCompare(b))
                      .map(([k, vals]) => {
                        const sensitive = maskedSet.has(k.toLowerCase());
                        return (
                          <tr key={k}>
                            <td className="w-1/3 px-3 py-2 align-top text-zinc-400">{k}</td>
                            <td className="break-all px-3 py-2 text-zinc-200">
                              {sensitive && (endpoint.is_sandbox || !unmaskHeaders) ? (
                                <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-300">
                                  [MASKED]
                                </span>
                              ) : (
                                <>
                                  {vals.join(", ")}
                                  {sensitive && (
                                    <span className="ml-2 rounded bg-amber-500/15 px-1 py-0.5 text-[10px] text-amber-300">
                                      revealed
                                    </span>
                                  )}
                                </>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Body Viewer (UTF-8 / Pretty JSON / Binary) */}
            <div>
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Body {event.is_binary ? `(Binary · ${event.body_size_bytes} bytes)` : ""}
                </h3>
                {event.is_binary ? (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setBinaryView((v) => (v === "hex" ? "base64" : "hex"))}
                      className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700"
                    >
                      {binaryView === "hex" ? "Show Base64" : "Show Hex Dump"}
                    </button>
                    <button
                      type="button"
                      onClick={() => downloadBase64Bytes(event.body_b64, `event-${event.id}.bin`)}
                      className="cursor-pointer rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                    >
                      Download Raw Bytes
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setPrettyBody((p) => !p)}
                    className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700"
                  >
                    {prettyBody ? "Show Raw" : "Pretty JSON"}
                  </button>
                )}
              </div>

              {event.is_binary ? (
                <div className="space-y-1.5">
                  <pre className="max-h-80 overflow-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 font-mono text-xs leading-relaxed text-zinc-200">
                    {binaryView === "hex" ? hexPreview?.hex : event.body_b64}
                  </pre>
                  {binaryView === "hex" && hexPreview?.truncated && (
                    <p className="text-[11px] text-zinc-500">
                      Showing first 1024 bytes of binary payload. Download raw bytes for full file.
                    </p>
                  )}
                </div>
              ) : (
                <pre className="max-h-96 overflow-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 font-mono text-xs leading-relaxed text-zinc-200">
                  {prettyBody ? highlightedBody : event.body || "(empty body)"}
                </pre>
              )}
            </div>

            {/* Copy as cURL */}
            <CurlBox endpoint={endpoint} event={event} isUnmasked={unmaskHeaders} />
          </div>
        ) : (
          /* Attempts & Diff Tab */
          <div className="space-y-5">
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Delivery Attempts Timeline (Newest First)
              </h3>

              {attemptsLoading && attempts.length === 0 ? (
                <p className="text-xs text-zinc-500">Loading attempts...</p>
              ) : attempts.length === 0 ? (
                <div className="rounded-lg border border-dashed border-zinc-800 bg-zinc-950/60 p-6 text-center text-xs text-zinc-500">
                  No delivery attempts recorded yet for this event. Click{" "}
                  <strong className="text-zinc-300">Replay</strong> while your CLI is connected.
                </div>
              ) : (
                <div className="divide-y divide-zinc-800 rounded-lg border border-zinc-800 bg-zinc-950">
                  {attempts.map((a) => {
                    const expanded = expandedAttemptId === a.id;
                    const ok = a.status === "success";
                    return (
                      <div key={a.id} className="p-3 text-xs">
                        <button
                          type="button"
                          onClick={() => setExpandedAttemptId(expanded ? null : a.id)}
                          className="flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 text-left"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
                                ok
                                  ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                                  : "border-rose-500/30 bg-rose-500/15 text-rose-300"
                              }`}
                            >
                              {a.response_status_code ?? a.status}
                            </span>
                            <span className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                              {a.trigger_type}
                            </span>
                            <span className="font-mono text-[11px] text-zinc-400">
                              {a.duration_ms}ms
                            </span>
                            {a.error_message && (
                              <span className="text-rose-300">{a.error_message}</span>
                            )}
                          </div>
                          <span className="font-mono text-[11px] text-zinc-500">
                            {new Date(a.attempted_at).toLocaleString()} {expanded ? "▾" : "▸"}
                          </span>
                        </button>

                        {expanded && (
                          <div className="mt-3 space-y-2 border-t border-zinc-800/80 pt-3">
                            {a.response_headers && Object.keys(a.response_headers).length > 0 && (
                              <div>
                                <div className="mb-1 text-[10px] font-semibold uppercase text-zinc-500">
                                  Response Headers
                                </div>
                                <pre className="max-h-36 overflow-auto rounded bg-zinc-900/80 p-2 font-mono text-[11px] text-zinc-300">
                                  {Object.entries(a.response_headers)
                                    .map(([k, vals]) => `${k}: ${vals.join(", ")}`)
                                    .join("\n")}
                                </pre>
                              </div>
                            )}
                            <div>
                              <div className="mb-1 text-[10px] font-semibold uppercase text-zinc-500">
                                Response Body {a.is_binary ? "(Binary Base64)" : ""}
                              </div>
                              <pre className="max-h-56 overflow-auto rounded bg-zinc-900/80 p-2 font-mono text-[11px] text-zinc-200">
                                {a.is_binary
                                  ? a.response_body_b64
                                  : prettyPrintIfJSON(a.response_body) || "(empty)"}
                              </pre>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Side-by-Side Diff Viewer */}
            <DiffViewer attempts={attempts} />
          </div>
        )}
      </div>
    </div>
  );
}
