"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import BurstModal from "@/components/BurstModal";
import EventDetail, { type InspectorTab } from "@/components/EventDetail";
import EventList, { type EventFilters } from "@/components/EventList";
import ResignModal from "@/components/ResignModal";
import {
  ApiError,
  getEndpoint,
  getEventDetail,
  getGitHubLoginURL,
  getStreamURL,
  listEndpointEvents,
  listEventAttempts,
  replayEvent,
  resolvePublicURL,
  type DeliveryAttempt,
  type Endpoint,
  type EventDetail as EventDetailModel,
  type EventSummary,
} from "@/lib/api";

const MAX_EVENTS_IN_MEMORY = 200;

function matchesClientFilters(ev: EventSummary, f: EventFilters): boolean {
  if (f.method && ev.method.toUpperCase() !== f.method.toUpperCase()) return false;
  if (f.delivery_state && ev.delivery_state !== f.delivery_state) return false;
  if (f.hmac_verified === "true" && ev.hmac_verified !== true) return false;
  if (f.hmac_verified === "false" && ev.hmac_verified !== false) return false;
  return true;
}

function upsertEvent(prev: EventSummary[], incoming: EventSummary): EventSummary[] {
  const idx = prev.findIndex((e) => e.id === incoming.id);
  if (idx >= 0) {
    const next = [...prev];
    next[idx] = incoming;
    return next;
  }
  return [incoming, ...prev].slice(0, MAX_EVENTS_IN_MEMORY);
}

export default function EndpointInspectorPage() {
  const params = useParams<{ id: string }>();
  const endpointId = typeof params?.id === "string" ? params.id : "";
  // Remount workspace cleanly whenever endpointId changes so zero events, unmasked headers,
  // checked bulk-replay IDs, or in-flight SSE/fetch requests can ever bleed across endpoints.
  return <EndpointInspectorWorkspace key={endpointId} endpointId={endpointId} />;
}

function EndpointInspectorWorkspace({ endpointId }: { endpointId: string }) {

  const [endpoint, setEndpoint] = useState<Endpoint | null>(null);
  const [endpointLoading, setEndpointLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [endpointError, setEndpointError] = useState<string | null>(null);

  const [streamStatus, setStreamStatus] = useState<"connecting" | "live" | "reconnecting">(
    "connecting"
  );
  const [events, setEvents] = useState<EventSummary[]>([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [eventsLoading, setEventsLoading] = useState(true);
  const [hasPendingSearchEvents, setHasPendingSearchEvents] = useState(false);

  const [filters, setFilters] = useState<EventFilters>({
    method: "",
    delivery_state: "",
    hmac_verified: "",
    q: "",
  });
  const [debouncedQuery, setDebouncedQuery] = useState("");

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<EventDetailModel | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [unmaskHeaders, setUnmaskHeaders] = useState(false);

  const [attempts, setAttempts] = useState<DeliveryAttempt[]>([]);
  const [attemptsLoading, setAttemptsLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<InspectorTab>("request");

  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set());
  const [showResignModal, setShowResignModal] = useState(false);
  const [showBurstModal, setShowBurstModal] = useState(false);

  const [replaying, setReplaying] = useState(false);
  const [replayError, setReplayError] = useState<string | null>(null);
  const [replayOffline, setReplayOffline] = useState(false);
  const [replayNotice, setReplayNotice] = useState<string | null>(null);

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [refreshNonce, setRefreshNonce] = useState(0);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const filtersRef = useRef<EventFilters>(filters);
  const selectedIdRef = useRef<string | null>(selectedId);
  const unmaskRef = useRef<boolean>(unmaskHeaders);
  const knownEventIdsRef = useRef<Set<string>>(new Set());
  const workspaceAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    workspaceAbortRef.current = ctrl;
    return () => {
      ctrl.abort();
      workspaceAbortRef.current = null;
    };
  }, []);

  useEffect(() => {
    filtersRef.current = filters;
  }, [filters]);

  useEffect(() => {
    selectedIdRef.current = selectedId;
  }, [selectedId]);

  useEffect(() => {
    unmaskRef.current = unmaskHeaders;
  }, [unmaskHeaders]);

  // Debounce free-text search input before hitting PostgreSQL ListEvents.
  useEffect(() => {
    const t = window.setTimeout(() => {
      setDebouncedQuery(filters.q.trim());
    }, 250);
    return () => window.clearTimeout(t);
  }, [filters.q]);

  const copyText = useCallback(async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1500);
    } catch {
      // ignore clipboard errors
    }
  }, []);

  const refreshEndpointMeta = useCallback(
    async (signal?: AbortSignal) => {
      if (!endpointId) return;
      try {
        const ep = await getEndpoint(endpointId, signal);
        setEndpoint(ep);
        setAuthRequired(false);
        setEndpointError(null);
      } catch (err) {
        if (signal?.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          setAuthRequired(true);
          setEndpoint(null);
        } else {
          setEndpointError(err instanceof Error ? err.message : "Failed to load endpoint");
        }
      } finally {
        if (!signal?.aborted) {
          setEndpointLoading(false);
        }
      }
    },
    [endpointId]
  );

  // Initial endpoint fetch; stops cleanly on 401/404.
  useEffect(() => {
    if (!endpointId) return;
    const ctrl = new AbortController();

    getEndpoint(endpointId, ctrl.signal)
      .then((ep) => {
        if (ctrl.signal.aborted) return;
        setEndpoint(ep);
        setAuthRequired(false);
        setEndpointError(null);
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          setAuthRequired(true);
          setEndpoint(null);
        } else {
          setEndpointError(err instanceof Error ? err.message : "Failed to load endpoint");
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setEndpointLoading(false);
      });

    return () => {
      ctrl.abort();
    };
  }, [endpointId]);

  const canStreamAndPoll = endpoint !== null && !authRequired && !endpointError;

  // Visibility-aware 10s status poll for tunnel_online & buffered_count; only runs while endpoint is valid.
  useEffect(() => {
    if (!canStreamAndPoll) return;
    const ctrl = new AbortController();
    const interval = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void refreshEndpointMeta(ctrl.signal);
      }
    }, 10_000);

    return () => {
      ctrl.abort();
      window.clearInterval(interval);
    };
  }, [canStreamAndPoll, refreshEndpointMeta]);

  // Fetch filtered event list whenever endpointId, filters, or manual refreshNonce change.
  useEffect(() => {
    if (!endpointId) return;
    const ctrl = new AbortController();

    listEndpointEvents(endpointId, {
      method: filters.method || undefined,
      delivery_state: filters.delivery_state || undefined,
      hmac_verified: filters.hmac_verified || undefined,
      q: debouncedQuery || undefined,
      limit: 100,
      signal: ctrl.signal,
    })
      .then((res) => {
        if (ctrl.signal.aborted) return;
        const capped = res.events.slice(0, MAX_EVENTS_IN_MEMORY);
        knownEventIdsRef.current = new Set(capped.map((e) => e.id));
        setEvents(capped);
        setTotalEvents(res.total);
        setHasPendingSearchEvents(false);
        setSelectedId((prev) => {
          if (prev && res.events.some((e) => e.id === prev)) return prev;
          return res.events.length > 0 ? res.events[0].id : null;
        });
      })
      .catch(() => {
        // Handled by endpoint auth/error banner
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setEventsLoading(false);
      });

    return () => {
      ctrl.abort();
    };
  }, [
    endpointId,
    filters.method,
    filters.delivery_state,
    filters.hmac_verified,
    debouncedQuery,
    refreshNonce,
  ]);

  // Helper to fetch detail & attempts for an event ID (used on selection & live SSE updates).
  const loadEventAndAttempts = useCallback(
    async (eventId: string, unmask: boolean, signal?: AbortSignal) => {
      try {
        const [detail, attList] = await Promise.all([
          getEventDetail(eventId, { unmask, signal }),
          listEventAttempts(eventId, signal),
        ]);
        if (signal?.aborted) return;
        setSelectedDetail(detail);
        setAttempts(attList);
      } catch {
        if (!signal?.aborted) {
          setSelectedDetail(null);
          setAttempts([]);
        }
      } finally {
        if (!signal?.aborted) {
          setDetailLoading(false);
          setAttemptsLoading(false);
        }
      }
    },
    []
  );

  // Load detail & attempts whenever selectedId or unmaskHeaders changes.
  useEffect(() => {
    if (!selectedId) return;
    const ctrl = new AbortController();
    Promise.all([
      getEventDetail(selectedId, { unmask: unmaskHeaders, signal: ctrl.signal }),
      listEventAttempts(selectedId, ctrl.signal),
    ])
      .then(([detail, attList]) => {
        if (ctrl.signal.aborted) return;
        setSelectedDetail(detail);
        setAttempts(attList);
      })
      .catch(() => {
        if (!ctrl.signal.aborted) {
          setSelectedDetail(null);
          setAttempts([]);
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) {
          setDetailLoading(false);
          setAttemptsLoading(false);
        }
      });
    return () => {
      ctrl.abort();
    };
  }, [selectedId, unmaskHeaders]);

  // Authenticated EventSource SSE stream (withCredentials: true).
  // Gated on canStreamAndPoll so 401/404 never opens an infinite reconnect loop;
  // reads active filters/selection via refs so SSE never reconnects on filter or selection changes.
  useEffect(() => {
    if (!endpointId || !canStreamAndPoll) return;
    let cancelled = false;
    let metaDebounceTimer: number | null = null;
    const sseFetchCtrl = new AbortController();

    const source = new EventSource(getStreamURL(endpointId), { withCredentials: true });

    source.onopen = () => {
      if (!cancelled) setStreamStatus("live");
    };

    source.addEventListener("webhook", (evt) => {
      if (cancelled) return;
      try {
        const incoming = JSON.parse((evt as MessageEvent).data) as EventSummary;
        const activeFilters = filtersRef.current;

        if (activeFilters.q.trim() !== "") {
          // While a raw_body search query is active, update already-visible rows in-place
          // and notify the user that new live events arrived without polluting search results.
          setEvents((prev) => {
            const idx = prev.findIndex((e) => e.id === incoming.id);
            if (idx >= 0) {
              const next = [...prev];
              next[idx] = incoming;
              return next;
            }
            return prev;
          });
          setHasPendingSearchEvents(true);
        } else if (matchesClientFilters(incoming, activeFilters)) {
          const isNewEvent = !knownEventIdsRef.current.has(incoming.id);
          knownEventIdsRef.current.add(incoming.id);
          setEvents((prev) => upsertEvent(prev, incoming));
          if (isNewEvent) {
            setTotalEvents((t) => t + 1);
          }
          setSelectedId((prev) => prev ?? incoming.id);
        } else {
          // If an existing row changed state so it no longer matches, still update in place if visible.
          setEvents((prev) => {
            const idx = prev.findIndex((e) => e.id === incoming.id);
            if (idx < 0) return prev;
            const next = [...prev];
            next[idx] = incoming;
            return next;
          });
        }

        // If the currently selected event updated (e.g., buffered -> delivered), refresh its detail & attempts.
        if (selectedIdRef.current === incoming.id) {
          void loadEventAndAttempts(incoming.id, unmaskRef.current, sseFetchCtrl.signal);
        }

        // Debounced refresh of tunnel_online & buffered_count.
        if (metaDebounceTimer !== null) window.clearTimeout(metaDebounceTimer);
        metaDebounceTimer = window.setTimeout(() => {
          if (!cancelled) void refreshEndpointMeta(sseFetchCtrl.signal);
        }, 500);
      } catch {
        // ignore malformed SSE payload
      }
    });

    source.onerror = () => {
      if (!cancelled) setStreamStatus("reconnecting");
    };

    return () => {
      cancelled = true;
      sseFetchCtrl.abort();
      if (metaDebounceTimer !== null) window.clearTimeout(metaDebounceTimer);
      source.close();
    };
  }, [endpointId, canStreamAndPoll, loadEventAndAttempts, refreshEndpointMeta]);

  const handleSelectEvent = useCallback((id: string) => {
    setSelectedId(id);
    setUnmaskHeaders(false); // Reset sensitive header visibility when switching events
    setDetailLoading(true);
    setAttemptsLoading(true);
    setReplayError(null);
    setReplayOffline(false);
    setReplayNotice(null);
  }, []);

  const handleReplay = useCallback(async () => {
    const id = selectedIdRef.current;
    if (!id || replaying) return;
    setReplaying(true);
    setReplayError(null);
    setReplayOffline(false);
    setReplayNotice(null);

    try {
      const attempt = await replayEvent(id);
      setAttempts((prev) => [attempt, ...prev]);
      const code = attempt.response_status_code ?? attempt.status;
      setReplayNotice(`Replay completed: ${code} (${attempt.duration_ms}ms) · ${attempt.trigger_type}`);
      setActiveTab("attempts");
      void refreshEndpointMeta(workspaceAbortRef.current?.signal);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.code === "TUNNEL_OFFLINE") {
        setReplayOffline(true);
        setReplayError("Tunnel is offline (409 TUNNEL_OFFLINE). Start the HookTap CLI to replay:");
      } else {
        setReplayError(err instanceof Error ? err.message : "Replay failed");
      }
    } finally {
      setReplaying(false);
    }
  }, [replaying, refreshEndpointMeta]);

  // Keyboard shortcuts: j/k navigate events, r replays selected event, / focuses search, Escape closes modals.
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const target = e.target as HTMLElement | null;
      const isFormField =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if (e.key === "Escape") {
        if (showResignModal) {
          setShowResignModal(false);
          return;
        }
        if (showBurstModal) {
          setShowBurstModal(false);
          return;
        }
        if (isFormField) {
          target.blur();
        }
        return;
      }

      if (isFormField || showResignModal || showBurstModal) return;

      if (e.key === "/") {
        e.preventDefault();
        searchInputRef.current?.focus();
        return;
      }

      if (e.key === "j" || e.key === "ArrowDown") {
        if (events.length === 0) return;
        e.preventDefault();
        const curIdx = events.findIndex((ev) => ev.id === selectedId);
        const nextIdx = curIdx < 0 ? 0 : Math.min(curIdx + 1, events.length - 1);
        handleSelectEvent(events[nextIdx].id);
        return;
      }

      if (e.key === "k" || e.key === "ArrowUp") {
        if (events.length === 0) return;
        e.preventDefault();
        const curIdx = events.findIndex((ev) => ev.id === selectedId);
        const prevIdx = curIdx <= 0 ? 0 : curIdx - 1;
        handleSelectEvent(events[prevIdx].id);
        return;
      }

      if (e.key === "r") {
        e.preventDefault();
        void handleReplay();
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [events, selectedId, showResignModal, showBurstModal, handleSelectEvent, handleReplay]);

  const checkedEvents = useMemo(
    () => events.filter((ev) => checkedIds.has(ev.id)),
    [events, checkedIds]
  );

  const activeSummary = useMemo(
    () => events.find((ev) => ev.id === selectedId) ?? null,
    [events, selectedId]
  );

  function handleToggleCheck(id: string) {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const cliCommand = endpoint ? `hooktap connect 3000 --endpoint ${endpoint.slug}` : "";
  const publicIngressURL = endpoint ? resolvePublicURL(endpoint.ingress_url) : "";

  return (
    <main className="mx-auto flex min-h-screen max-w-[1440px] flex-col px-4 py-5 sm:px-6">
      {/* Top Bar */}
      <header className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 pb-4">
        <div className="flex items-center gap-2.5 text-sm">
          <Link href="/" className="font-bold text-zinc-50 hover:text-emerald-400">
            HookTap
          </Link>
          <span className="text-zinc-700">/</span>
          <Link href="/dashboard" className="text-zinc-400 hover:text-zinc-200">
            Dashboard
          </Link>
          <span className="text-zinc-700">/</span>
          <span className="font-medium text-zinc-100">
            {endpoint ? endpoint.name : endpointId || "Inspector"}
          </span>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-zinc-300">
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
          <Link
            href="/dashboard"
            className="rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1 text-zinc-300 hover:bg-zinc-800"
          >
            All Endpoints
          </Link>
        </div>
      </header>

      {endpointLoading ? (
        <div className="flex flex-1 items-center justify-center text-sm text-zinc-500">
          Loading endpoint inspector...
        </div>
      ) : authRequired ? (
        <div className="mx-auto mt-12 max-w-md rounded-xl border border-zinc-800 bg-zinc-900/60 p-8 text-center">
          <h1 className="text-xl font-bold text-zinc-50">Sign in to inspect this endpoint</h1>
          <p className="mt-2 text-sm text-zinc-400">
            This endpoint is private. Authenticate with GitHub to view live webhooks and replay
            events.
          </p>
          <a
            href={getGitHubLoginURL(`/endpoints/${endpointId}`)}
            className="mt-5 inline-flex rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-zinc-950 hover:bg-emerald-400"
          >
            Sign in with GitHub
          </a>
        </div>
      ) : endpointError || !endpoint ? (
        <div className="mx-auto mt-12 max-w-md rounded-xl border border-rose-500/40 bg-rose-500/10 p-6 text-center text-sm text-rose-200">
          <p>{endpointError || "Endpoint not found."}</p>
          <Link
            href="/dashboard"
            className="mt-4 inline-block rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
          >
            Back to Dashboard
          </Link>
        </div>
      ) : (
        <>
          {/* Live Status Bar */}
          <section className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800 bg-zinc-900/60 px-4 py-3 text-xs">
            <div className="flex flex-wrap items-center gap-2.5">
              {/* CLI Online / Offline Badge */}
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
                  endpoint.tunnel_online
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border-zinc-700 bg-zinc-950 text-zinc-400"
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    endpoint.tunnel_online ? "bg-emerald-400" : "bg-zinc-500"
                  }`}
                />
                CLI {endpoint.tunnel_online ? "ONLINE" : "OFFLINE"}
              </span>

              {/* Buffered Queue Count */}
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 font-mono ${
                  endpoint.buffered_count > 0
                    ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                    : "border-zinc-800 bg-zinc-950 text-zinc-400"
                }`}
              >
                Buffered: {endpoint.buffered_count}
              </span>

              {/* Copyable Ingress URL */}
              <div className="flex items-center gap-1.5">
                <code className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1 font-mono text-emerald-300">
                  {publicIngressURL}
                </code>
                <button
                  type="button"
                  onClick={() => copyText(publicIngressURL, "url")}
                  className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700"
                >
                  {copiedKey === "url" ? "Copied!" : "Copy URL"}
                </button>
              </div>
            </div>

            {/* Quick hooktap connect command */}
            <div className="flex items-center gap-1.5">
              <code className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1 font-mono text-[11px] text-zinc-300">
                {cliCommand}
              </code>
              <button
                type="button"
                onClick={() => copyText(cliCommand, "cli")}
                className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700"
              >
                {copiedKey === "cli" ? "Copied!" : "Copy CLI"}
              </button>
            </div>
          </section>

          {/* Split-Pane Inspector */}
          <section className="grid min-h-[620px] flex-1 grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="lg:col-span-4 xl:col-span-4">
              <EventList
                events={events}
                total={totalEvents}
                loading={eventsLoading}
                selectedId={selectedId}
                checkedIds={checkedIds}
                filters={filters}
                hasPendingSearchEvents={hasPendingSearchEvents}
                searchInputRef={searchInputRef}
                onSelect={handleSelectEvent}
                onToggleCheck={handleToggleCheck}
                onClearChecks={() => setCheckedIds(new Set())}
                onFiltersChange={(next) => {
                  setEventsLoading(true);
                  setFilters(next);
                }}
                onRefresh={() => {
                  setEventsLoading(true);
                  setRefreshNonce((n) => n + 1);
                }}
              />
            </div>

            <div className="lg:col-span-8 xl:col-span-8">
              <EventDetail
                endpoint={endpoint}
                event={selectedDetail}
                detailLoading={detailLoading}
                attempts={attempts}
                attemptsLoading={attemptsLoading}
                activeTab={activeTab}
                unmaskHeaders={unmaskHeaders}
                replaying={replaying}
                replayError={replayError}
                replayOffline={replayOffline}
                replayNotice={replayNotice}
                onTabChange={setActiveTab}
                onToggleUnmask={() => {
                  setDetailLoading(true);
                  setUnmaskHeaders((prev) => !prev);
                }}
                onReplay={() => void handleReplay()}
                onOpenResign={() => setShowResignModal(true)}
                onOpenBurst={() => setShowBurstModal(true)}
                onEndpointUpdated={(updated) => setEndpoint(updated)}
              />
            </div>
          </section>

          {/* Modals */}
          {showResignModal && selectedDetail && (
            <ResignModal
              endpoint={endpoint}
              event={selectedDetail}
              onClose={() => setShowResignModal(false)}
              onSuccess={(attempt) => {
                setAttempts((prev) => [attempt, ...prev]);
                setReplayError(null);
                setReplayOffline(false);
                setReplayNotice(
                  `Edited replay completed: ${attempt.response_status_code ?? attempt.status} (${attempt.duration_ms}ms)`
                );
                setActiveTab("attempts");
                void refreshEndpointMeta(workspaceAbortRef.current?.signal);
              }}
            />
          )}

          {showBurstModal && (
            <BurstModal
              endpoint={endpoint}
              selectedEvents={checkedEvents}
              activeEvent={activeSummary}
              onClose={() => setShowBurstModal(false)}
              onBulkComplete={() => {
                if (selectedId) {
                  void loadEventAndAttempts(
                    selectedId,
                    unmaskHeaders,
                    workspaceAbortRef.current?.signal
                  );
                }
                void refreshEndpointMeta(workspaceAbortRef.current?.signal);
              }}
            />
          )}
        </>
      )}
    </main>
  );
}
