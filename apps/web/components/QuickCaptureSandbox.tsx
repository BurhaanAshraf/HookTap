"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import CliInstallCard from "@/components/CliInstallCard";
import {
  createSandbox,
  getEventDetail,
  getStreamURL,
  listEndpointEvents,
  resolvePublicURL,
  type EventDetail,
  type EventSummary,
  type SandboxEndpoint,
} from "@/lib/api";

const STORAGE_KEY = "hooktap_quick_capture_sandbox";

function formatJSONIfPossible(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function methodBadgeClass(method: string): string {
  switch (method.toUpperCase()) {
    case "POST":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "GET":
      return "bg-sky-500/15 text-sky-300 border-sky-500/30";
    case "PUT":
    case "PATCH":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    case "DELETE":
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    default:
      return "bg-zinc-700/40 text-zinc-300 border-zinc-700";
  }
}

export default function QuickCaptureSandbox() {
  const [sandbox, setSandbox] = useState<SandboxEndpoint | null>(null);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [streamStatus, setStreamStatus] = useState<"idle" | "connecting" | "live" | "reconnecting">("idle");
  const [events, setEvents] = useState<EventSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<EventDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [prettyBody, setPrettyBody] = useState(true);

  const publicIngressURL = useMemo(
    () => (sandbox ? resolvePublicURL(sandbox.ingress_url) : ""),
    [sandbox]
  );

  const curlCommand = useMemo(() => {
    if (!publicIngressURL) return "";
    return [
      `curl -X POST ${publicIngressURL}/webhook \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -H "Authorization: Bearer sk_test_demo_secret" \\`,
      `  -d '{"event":"payment.succeeded","amount":4200,"currency":"usd"}'`,
    ].join("\n");
  }, [publicIngressURL]);

  const handleCopy = useCallback(async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      // Clipboard API may be unavailable in non-HTTPS contexts
    }
  }, []);

  const handleCreateSandbox = useCallback(async () => {
    setCreating(true);
    setError(null);
    try {
      const created = await createSandbox();
      setSandbox(created);
      setEvents([]);
      setSelectedId(null);
      setSelectedDetail(null);
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(created));
      } catch {
        // ignore storage errors
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create sandbox");
    } finally {
      setCreating(false);
    }
  }, []);

  // Restore unexpired sandbox from localStorage on mount (deferred via microtask to avoid sync setState in effect)
  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled) return;
      try {
        const saved = localStorage.getItem(STORAGE_KEY);
        if (!saved) return;
        const parsed = JSON.parse(saved) as SandboxEndpoint;
        if (parsed?.id && parsed?.expires_at && new Date(parsed.expires_at).getTime() > Date.now()) {
          setSandbox(parsed);
        } else {
          localStorage.removeItem(STORAGE_KEY);
        }
      } catch {
        // ignore invalid stored state
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // Load initial events & connect to live SSE stream when sandbox is active
  useEffect(() => {
    if (!sandbox) {
      return;
    }

    let cancelled = false;
    listEndpointEvents(sandbox.id, { limit: 50 })
      .then((data) => {
        if (cancelled) return;
        setEvents(data.events);
        if (data.events.length > 0) {
          setSelectedId((prev) => prev ?? data.events[0].id);
        }
      })
      .catch(() => {
        // Endpoint may have expired or server restarted
      });

    const source = new EventSource(getStreamURL(sandbox.id));

    source.onopen = () => {
      if (!cancelled) setStreamStatus("live");
    };

    source.addEventListener("webhook", (evt) => {
      if (cancelled) return;
      try {
        const incoming = JSON.parse((evt as MessageEvent).data) as EventSummary;
        setEvents((prev) => {
          if (prev.some((e) => e.id === incoming.id)) return prev;
          return [incoming, ...prev].slice(0, 100);
        });
        setSelectedId((prev) => prev ?? incoming.id);
      } catch {
        // ignore malformed frame
      }
    });

    source.onerror = () => {
      if (!cancelled) setStreamStatus("reconnecting");
    };

    return () => {
      cancelled = true;
      source.close();
    };
  }, [sandbox]);

  // Fetch full event detail whenever selectedId changes
  useEffect(() => {
    if (!selectedId) {
      return;
    }
    let cancelled = false;
    getEventDetail(selectedId)
      .then((detail) => {
        if (!cancelled) setSelectedDetail(detail);
      })
      .catch(() => {
        if (!cancelled) setSelectedDetail(null);
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  const maskedSet = useMemo(
    () => new Set((selectedDetail?.masked_headers ?? []).map((h) => h.toLowerCase())),
    [selectedDetail]
  );

  return (
    <section className="mx-auto w-full max-w-6xl px-6 py-10">
      {/* Top Navigation */}
      <nav className="mb-8 flex items-center justify-between text-xs">
        <span className="text-base font-bold text-zinc-100">HookTap</span>
        <div className="flex items-center gap-3">
          <Link
            href="/device"
            className="rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-zinc-300 hover:bg-zinc-800"
          >
            CLI Login
          </Link>
          <Link
            href="/dashboard"
            className="rounded-md border border-zinc-700 bg-zinc-800 px-3 py-1.5 font-medium text-zinc-100 hover:bg-zinc-700"
          >
            Dashboard
          </Link>
        </div>
      </nav>

      {/* Hero Header */}
      <div className="mb-8 flex flex-col items-start justify-between gap-4 border-b border-zinc-800 pb-8 md:flex-row md:items-center">
        <div>
          <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-zinc-800 bg-zinc-900/80 px-3 py-1 text-xs font-medium text-emerald-400">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            HookTap — Webhook Tunnel, Live Inspector &amp; Replay Gateway
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-zinc-50 sm:text-4xl">
            Inspect Live Webhooks in Under 5 Seconds
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-zinc-400">
            Zero-login Quick Capture sandbox (24h TTL, 100 KB max payload, exact raw-byte storage,
            live SSE streaming, and permanent ingress masking of sensitive headers).
          </p>
        </div>

        <button
          type="button"
          onClick={handleCreateSandbox}
          disabled={creating}
          className="inline-flex shrink-0 cursor-pointer items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {creating ? "Creating..." : sandbox ? "New Quick Capture" : "Create Quick Capture"}
        </button>
      </div>

      {error && (
        <div className="mb-6 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {!sandbox ? (
        <div className="rounded-xl border border-dashed border-zinc-800 bg-zinc-900/40 p-12 text-center">
          <p className="text-base font-medium text-zinc-200">
            Spin up a disposable webhook URL with one click
          </p>
          <p className="mt-2 text-sm text-zinc-400">
            Click <strong className="text-zinc-200">Create Quick Capture</strong> above to generate
            an instant <code className="rounded bg-zinc-900 px-1.5 py-0.5 text-zinc-200">/in/&lt;slug&gt;</code>{" "}
            endpoint and watch incoming requests stream live over SSE.
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Sandbox Endpoint Bar & Copyable cURL */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Ingress URL
                </span>
                <code className="rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1 font-mono text-sm text-emerald-300">
                  {publicIngressURL}
                </code>
                <button
                  type="button"
                  onClick={() => handleCopy(publicIngressURL, "url")}
                  className="cursor-pointer rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
                >
                  {copiedKey === "url" ? "Copied!" : "Copy URL"}
                </button>
              </div>

              <div className="flex items-center gap-3 text-xs">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-800 bg-zinc-950 px-2.5 py-1 text-zinc-300">
                  <span
                    className={`h-2 w-2 rounded-full ${
                      streamStatus === "live"
                        ? "bg-emerald-400"
                        : streamStatus === "connecting"
                        ? "bg-amber-400"
                        : "bg-rose-400"
                    }`}
                  />
                  SSE: {streamStatus}
                </span>
                <span className="text-zinc-500">
                  Events: {events.length}/100
                </span>
              </div>
            </div>

            <div className="mt-4">
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-400">
                  Test with cURL (note: <code className="text-zinc-300">Authorization</code>,{" "}
                  <code className="text-zinc-300">Cookie</code>, and{" "}
                  <code className="text-zinc-300">X-Api-Key</code> are permanently masked at ingress)
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(curlCommand, "curl")}
                  className="cursor-pointer rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
                >
                  {copiedKey === "curl" ? "Copied!" : "Copy cURL"}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 font-mono text-xs leading-relaxed text-zinc-200">
                {curlCommand}
              </pre>
            </div>
          </div>

          {/* Live Split-Pane Inspector */}
          <div className="grid min-h-[420px] grid-cols-1 gap-4 lg:grid-cols-12">
            {/* Left Pane: Event List */}
            <div className="flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/50 lg:col-span-5">
              <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Live Requests ({events.length})
                </h2>
                <span className="text-xs text-zinc-500">Newest first</span>
              </div>

              {events.length === 0 ? (
                <div className="flex flex-1 flex-col items-center justify-center p-8 text-center text-sm text-zinc-500">
                  Waiting for incoming webhooks...
                  <span className="mt-1 text-xs text-zinc-600">
                    Run the cURL command above to see requests appear instantly.
                  </span>
                </div>
              ) : (
                <ul className="divide-y divide-zinc-800/80 overflow-y-auto max-h-[540px]">
                  {events.map((ev) => {
                    const active = ev.id === selectedId;
                    return (
                      <li key={ev.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedId(ev.id)}
                          className={`flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-3 text-left transition ${
                            active ? "bg-zinc-800/80" : "hover:bg-zinc-800/40"
                          }`}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span
                                className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${methodBadgeClass(
                                  ev.method
                                )}`}
                              >
                                {ev.method}
                              </span>
                              <span className="truncate font-mono text-xs text-zinc-200">
                                {ev.subpath || "/"}
                                {ev.query_string ? `?${ev.query_string}` : ""}
                              </span>
                            </div>
                            <div className="mt-1 flex items-center gap-3 text-[11px] text-zinc-500">
                              <span>{ev.body_size_bytes} B</span>
                              <span>{ev.content_type || "no content-type"}</span>
                            </div>
                          </div>
                          <span className="shrink-0 font-mono text-[11px] text-zinc-500">
                            {new Date(ev.received_at).toLocaleTimeString()}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            {/* Right Pane: Event Detail */}
            <div className="flex flex-col rounded-xl border border-zinc-800 bg-zinc-900/50 lg:col-span-7">
              <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                  Request Inspector
                </h2>
                {selectedDetail && (
                  <span className="font-mono text-[11px] text-zinc-500">
                    ID: {selectedDetail.id}
                  </span>
                )}
              </div>

              {!selectedId ? (
                <div className="flex flex-1 items-center justify-center p-8 text-sm text-zinc-500">
                  Select a captured event to inspect headers and raw payload.
                </div>
              ) : detailLoading || !selectedDetail ? (
                <div className="flex flex-1 items-center justify-center p-8 text-sm text-zinc-500">
                  Loading event details...
                </div>
              ) : (
                <div className="space-y-5 overflow-y-auto p-4 max-h-[540px]">
                  {/* Metadata */}
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono font-semibold ${methodBadgeClass(
                        selectedDetail.method
                      )}`}
                    >
                      {selectedDetail.method}
                    </span>
                    <code className="rounded bg-zinc-950 px-2 py-0.5 font-mono text-zinc-200">
                      {selectedDetail.subpath || "/"}
                      {selectedDetail.query_string ? `?${selectedDetail.query_string}` : ""}
                    </code>
                    <span className="text-zinc-500">• {selectedDetail.body_size_bytes} bytes</span>
                    <span className="text-zinc-500">• IP {selectedDetail.source_ip}</span>
                  </div>

                  {/* Headers */}
                  <div>
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                        Headers
                      </h3>
                      {maskedSet.size > 0 && (
                        <span className="text-[11px] text-amber-300/80">
                          Sensitive headers permanently masked at ingress
                        </span>
                      )}
                    </div>
                    <div className="overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950">
                      <table className="w-full text-left font-mono text-xs">
                        <tbody className="divide-y divide-zinc-800/70">
                          {Object.entries(selectedDetail.headers)
                            .sort(([a], [b]) => a.localeCompare(b))
                            .map(([key, vals]) => {
                              const isMasked = maskedSet.has(key.toLowerCase());
                              return (
                                <tr key={key}>
                                  <td className="w-1/3 px-3 py-2 align-top text-zinc-400">
                                    {key}
                                  </td>
                                  <td className="break-all px-3 py-2 text-zinc-200">
                                    {isMasked ? (
                                      <span className="inline-flex items-center gap-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-300">
                                        [MASKED]
                                      </span>
                                    ) : (
                                      vals.join(", ")
                                    )}
                                  </td>
                                </tr>
                              );
                            })}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {/* Body */}
                  <div>
                    <div className="mb-2 flex items-center justify-between">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                        Body {selectedDetail.is_binary ? "(Binary / Base64)" : ""}
                      </h3>
                      {!selectedDetail.is_binary && (
                        <button
                          type="button"
                          onClick={() => setPrettyBody((p) => !p)}
                          className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700"
                        >
                          {prettyBody ? "Show Raw" : "Pretty JSON"}
                        </button>
                      )}
                    </div>
                    <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 font-mono text-xs leading-relaxed text-zinc-200">
                      {selectedDetail.is_binary
                        ? selectedDetail.body_b64
                        : prettyBody
                        ? formatJSONIfPossible(selectedDetail.body)
                        : selectedDetail.body || "(empty body)"}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Compact CLI Install Card below Quick Capture */}
      <CliInstallCard
        title="Forward Webhooks to Localhost with the HookTap CLI"
        description="Install the standalone CLI to tunnel persistent endpoints to your local server with offline buffering and instant replay."
        showNextSteps
        className="mt-6"
      />
    </section>
  );
}
