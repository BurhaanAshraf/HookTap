"use client";

import { useEffect, useRef, useState } from "react";
import {
  ApiError,
  bulkReplay,
  getJobStatus,
  scheduleReplay,
  startBurstTest,
  type BurstJobSummary,
  type Endpoint,
  type EventSummary,
  type JobStatusResponse,
  type ReplayJobSummary,
} from "@/lib/api";

interface BurstModalProps {
  endpoint: Endpoint;
  selectedEvents: EventSummary[];
  activeEvent: EventSummary | null;
  onClose: () => void;
  onBulkComplete: () => void;
}

type ModalTab = "bulk" | "scheduled" | "burst";

const MAX_BULK_EVENTS = 50;
const POLL_INTERVAL_MS = 500;
const SCHEDULE_PRESETS = [
  { label: "3s", value: 3 },
  { label: "10s", value: 10 },
  { label: "30s", value: 30 },
  { label: "60s", value: 60 },
  { label: "5m", value: 300 },
];

function sleepAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve(false);
      return;
    }
    const timer = window.setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    function onAbort() {
      window.clearTimeout(timer);
      resolve(false);
    }
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function isTerminalStatus(status: string): boolean {
  return status === "completed" || status === "failed";
}

export default function BurstModal({
  endpoint,
  selectedEvents,
  activeEvent,
  onClose,
  onBulkComplete,
}: BurstModalProps) {
  const [tab, setTab] = useState<ModalTab>("bulk");

  // Bulk Replay state
  const [bulkRunning, setBulkRunning] = useState(false);
  const [bulkJob, setBulkJob] = useState<JobStatusResponse<ReplayJobSummary> | null>(null);
  const [bulkError, setBulkError] = useState<string | null>(null);
  const [bulkOffline, setBulkOffline] = useState(false);

  // Scheduled Replay state
  const [delaySec, setDelaySec] = useState(10);
  const [schedRunning, setSchedRunning] = useState(false);
  const [schedJob, setSchedJob] = useState<JobStatusResponse<ReplayJobSummary> | null>(null);
  const [schedError, setSchedError] = useState<string | null>(null);
  const [schedMode, setSchedMode] = useState<string | null>(null);

  // Burst Test state
  const [burstCount, setBurstCount] = useState(20);
  const [burstConcurrency, setBurstConcurrency] = useState(5);
  const [burstRunning, setBurstRunning] = useState(false);
  const [burstJob, setBurstJob] = useState<JobStatusResponse<BurstJobSummary> | null>(null);
  const [burstError, setBurstError] = useState<string | null>(null);
  const [burstOffline, setBurstOffline] = useState(false);

  const mountedRef = useRef(true);
  const tabAbortsRef = useRef<Map<ModalTab, AbortController>>(new Map());

  // Abort all per-tab in-flight requests and polling immediately if the modal closes or unmounts.
  useEffect(() => {
    mountedRef.current = true;
    const aborts = tabAbortsRef.current;
    return () => {
      mountedRef.current = false;
      aborts.forEach((ctrl) => ctrl.abort());
      aborts.clear();
    };
  }, []);

  const targetEvents =
    selectedEvents.length > 0 ? selectedEvents : activeEvent ? [activeEvent] : [];
  const primaryEvent = activeEvent ?? targetEvents[0] ?? null;

  function beginTabTask(tabKey: ModalTab): AbortController {
    tabAbortsRef.current.get(tabKey)?.abort();
    const ctrl = new AbortController();
    tabAbortsRef.current.set(tabKey, ctrl);
    return ctrl;
  }

  async function pollUntilTerminal<TSummary>(
    jobId: string,
    ctrl: AbortController,
    onUpdate: (rec: JobStatusResponse<TSummary>) => void,
    onError: (msg: string) => void
  ): Promise<void> {
    while (!ctrl.signal.aborted) {
      const ok = await sleepAbortable(POLL_INTERVAL_MS, ctrl.signal);
      if (!ok || ctrl.signal.aborted) return;

      try {
        const rec = await getJobStatus<TSummary>(jobId, ctrl.signal);
        if (ctrl.signal.aborted) return;
        onUpdate(rec);
        if (isTerminalStatus(rec.status)) {
          onBulkComplete();
          return;
        }
      } catch (err) {
        if (ctrl.signal.aborted) return;
        // Stop polling immediately on 401/404.
        if (err instanceof ApiError && (err.status === 404 || err.status === 401)) {
          onError(
            err.status === 401
              ? "Session expired (401). Sign in again to check job status."
              : "Job status record no longer available (404)."
          );
          return;
        }
        onError(err instanceof Error ? err.message : "Failed to poll job status");
        return;
      }
    }
  }

  async function handleRunBulk() {
    if (targetEvents.length === 0 || targetEvents.length > MAX_BULK_EVENTS || bulkRunning) return;
    setBulkRunning(true);
    setBulkJob(null);
    setBulkError(null);
    setBulkOffline(false);

    const ctrl = beginTabTask("bulk");
    try {
      const res = await bulkReplay(
        endpoint.id,
        targetEvents.map((e) => e.id),
        ctrl.signal
      );
      if (ctrl.signal.aborted) return;

      setBulkJob({
        job_id: res.job_id,
        type: "replay",
        mode: res.mode,
        endpoint_id: res.endpoint_id,
        status: res.status,
        scheduled_at: res.scheduled_at,
      });

      await pollUntilTerminal<ReplayJobSummary>(
        res.job_id,
        ctrl,
        (rec) => setBulkJob(rec),
        (msg) => setBulkError(msg)
      );
    } catch (err) {
      if (ctrl.signal.aborted) return;
      if (err instanceof ApiError && err.status === 409 && err.code === "TUNNEL_OFFLINE") {
        setBulkOffline(true);
        setBulkError("Tunnel is offline (409 TUNNEL_OFFLINE). Connect your CLI to bulk replay:");
      } else {
        setBulkError(err instanceof Error ? err.message : "Bulk replay failed");
      }
    } finally {
      if (mountedRef.current && tabAbortsRef.current.get("bulk") === ctrl) setBulkRunning(false);
    }
  }

  async function handleScheduleReplay() {
    if (!primaryEvent || schedRunning) return;
    const rawDelay = Number.isFinite(delaySec) ? delaySec : 10;
    const clampedDelay = Math.max(1, Math.min(86400, Math.floor(rawDelay)));
    setDelaySec(clampedDelay);
    setSchedRunning(true);
    setSchedJob(null);
    setSchedError(null);
    setSchedMode(null);

    const ctrl = beginTabTask("scheduled");
    try {
      const res = await scheduleReplay(primaryEvent.id, clampedDelay, ctrl.signal);
      if (ctrl.signal.aborted) return;

      setSchedMode(res.mode);
      setSchedJob({
        job_id: res.job_id,
        type: "replay",
        mode: res.mode,
        endpoint_id: res.endpoint_id,
        event_id: res.event_id,
        status: res.status,
        scheduled_at: res.scheduled_at,
      });

      await pollUntilTerminal<ReplayJobSummary>(
        res.job_id,
        ctrl,
        (rec) => setSchedJob(rec),
        (msg) => setSchedError(msg)
      );
    } catch (err) {
      if (ctrl.signal.aborted) return;
      setSchedError(err instanceof Error ? err.message : "Failed to schedule replay");
    } finally {
      if (mountedRef.current && tabAbortsRef.current.get("scheduled") === ctrl) setSchedRunning(false);
    }
  }

  async function handleRunBurst() {
    if (!primaryEvent || burstRunning) return;
    const rawCount = Number.isFinite(burstCount) ? burstCount : 20;
    const rawConc = Number.isFinite(burstConcurrency) ? burstConcurrency : 5;
    const count = Math.max(1, Math.min(100, Math.floor(rawCount)));
    const concurrency = Math.max(1, Math.min(20, Math.floor(rawConc)));
    setBurstCount(count);
    setBurstConcurrency(concurrency);
    setBurstRunning(true);
    setBurstJob(null);
    setBurstError(null);
    setBurstOffline(false);

    const ctrl = beginTabTask("burst");
    try {
      const res = await startBurstTest(primaryEvent.id, count, concurrency, ctrl.signal);
      if (ctrl.signal.aborted) return;

      setBurstJob({
        job_id: res.job_id,
        type: "burst",
        mode: res.mode,
        endpoint_id: res.endpoint_id,
        event_id: res.event_id,
        status: res.status,
        scheduled_at: res.scheduled_at,
      });

      await pollUntilTerminal<BurstJobSummary>(
        res.job_id,
        ctrl,
        (rec) => setBurstJob(rec),
        (msg) => setBurstError(msg)
      );
    } catch (err) {
      if (ctrl.signal.aborted) return;
      if (err instanceof ApiError && err.status === 409 && err.code === "TUNNEL_OFFLINE") {
        setBurstOffline(true);
        setBurstError("Tunnel is offline (409 TUNNEL_OFFLINE). Connect your CLI to run a burst:");
      } else if (
        err instanceof ApiError &&
        err.status === 409 &&
        err.code === "BURST_ALREADY_RUNNING"
      ) {
        setBurstError(
          "Another burst test is already running for this endpoint (409 BURST_ALREADY_RUNNING). Wait for it to finish."
        );
      } else {
        setBurstError(err instanceof Error ? err.message : "Burst test failed");
      }
    } finally {
      if (mountedRef.current && tabAbortsRef.current.get("burst") === ctrl) setBurstRunning(false);
    }
  }

  function handleClose() {
    tabAbortsRef.current.forEach((ctrl) => ctrl.abort());
    tabAbortsRef.current.clear();
    onClose();
  }

  const cliConnectCmd = `hooktap connect 3000 --endpoint ${endpoint.slug}`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Bulk, Scheduled and Burst Replay"
    >
      <div className="w-full max-w-xl rounded-xl border border-zinc-800 bg-zinc-900">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-4">
          <h2 className="text-base font-bold text-zinc-50">Bulk / Scheduled / Burst Replay</h2>
          <button
            type="button"
            onClick={handleClose}
            className="cursor-pointer rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            ✕
          </button>
        </div>

        {/* Tabs */}
        <div className="flex border-b border-zinc-800 px-5 text-xs">
          {(
            [
              ["bulk", "Bulk Replay"],
              ["scheduled", "Scheduled Replay"],
              ["burst", "Burst Test"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`cursor-pointer border-b-2 px-3 py-2.5 font-medium transition ${
                tab === key
                  ? "border-emerald-400 text-emerald-300"
                  : "border-transparent text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="space-y-4 p-5 text-xs">
          {/* BULK REPLAY TAB */}
          {tab === "bulk" && (
            <>
              <p className="text-zinc-400">
                Replay{" "}
                <strong className="text-zinc-200">
                  {targetEvents.length} {targetEvents.length === 1 ? "event" : "events"}
                </strong>{" "}
                server-side via <code>POST /api/v1/endpoints/:id/bulk-replay</code> (max{" "}
                {MAX_BULK_EVENTS} events, concurrency 5, idempotent delivery). Select multiple
                events in the left pane to bulk replay.
              </p>

              {targetEvents.length > MAX_BULK_EVENTS && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-amber-200">
                  Selected {targetEvents.length} events, which exceeds the maximum of{" "}
                  {MAX_BULK_EVENTS} events per bulk replay.
                </div>
              )}

              {bulkError && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-rose-200">
                  <div>{bulkError}</div>
                  {bulkOffline && (
                    <code className="mt-1.5 block rounded bg-zinc-950 px-2 py-1 font-mono text-[11px] text-amber-300">
                      {cliConnectCmd}
                    </code>
                  )}
                </div>
              )}

              {bulkJob && (
                <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="text-zinc-400">Job {bulkJob.job_id}</span>
                    <span
                      className={
                        bulkJob.status === "completed"
                          ? "text-emerald-300"
                          : bulkJob.status === "failed"
                          ? "text-rose-300"
                          : "text-sky-300"
                      }
                    >
                      {bulkJob.status} {bulkJob.mode ? `(${bulkJob.mode})` : ""}
                    </span>
                  </div>
                  {bulkJob.summary && (
                    <div className="grid grid-cols-3 gap-2 border-t border-zinc-800 pt-2 text-zinc-300">
                      <div>Succeeded: {bulkJob.summary.succeeded}</div>
                      <div>HTTP Err: {bulkJob.summary.http_error}</div>
                      <div>Offline: {bulkJob.summary.tunnel_offline + bulkJob.summary.skipped_offline}</div>
                      <div>Timeout: {bulkJob.summary.timeout}</div>
                      <div>Net Err: {bulkJob.summary.network_error}</div>
                      <div>Duration: {bulkJob.summary.total_duration_ms}ms</div>
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={handleClose}
                  className="cursor-pointer rounded-lg border border-zinc-700 px-4 py-2 text-zinc-300 hover:bg-zinc-800"
                >
                  Close
                </button>
                <button
                  type="button"
                  disabled={
                    bulkRunning ||
                    targetEvents.length === 0 ||
                    targetEvents.length > MAX_BULK_EVENTS
                  }
                  onClick={handleRunBulk}
                  className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-zinc-950 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {bulkRunning
                    ? "Running Bulk Replay..."
                    : `Replay ${targetEvents.length} Event${targetEvents.length === 1 ? "" : "s"}`}
                </button>
              </div>
            </>
          )}

          {/* SCHEDULED REPLAY TAB */}
          {tab === "scheduled" && (
            <>
              <p className="text-zinc-400">
                Schedule a delayed replay of{" "}
                <code className="text-zinc-200">{primaryEvent?.id ?? "(select an event)"}</code> via{" "}
                <code>POST /api/v1/events/:id/schedule-replay</code>. Allowed even if your CLI is
                currently offline.
              </p>

              <div>
                <label className="mb-1 block text-zinc-400">Delay (seconds, 1–86400)</label>
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    min={1}
                    max={86400}
                    value={delaySec}
                    onChange={(e) => setDelaySec(Number(e.target.value))}
                    disabled={schedRunning}
                    className="w-36 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none disabled:opacity-50"
                  />
                  <div className="flex flex-wrap gap-1.5">
                    {SCHEDULE_PRESETS.map((p) => (
                      <button
                        key={p.value}
                        type="button"
                        disabled={schedRunning}
                        onClick={() => setDelaySec(p.value)}
                        className={`cursor-pointer rounded border px-2 py-1 text-[11px] ${
                          delaySec === p.value
                            ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                            : "border-zinc-700 bg-zinc-950 text-zinc-300 hover:bg-zinc-800"
                        }`}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {schedError && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-rose-200">
                  {schedError}
                </div>
              )}

              {schedJob && (
                <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="text-zinc-400">Job {schedJob.job_id}</span>
                    <span
                      className={
                        schedJob.status === "completed"
                          ? "text-emerald-300"
                          : schedJob.status === "failed"
                          ? "text-rose-300"
                          : "text-sky-300"
                      }
                    >
                      {schedJob.status} {schedMode ? `(${schedMode})` : ""}
                    </span>
                  </div>
                  <div className="text-zinc-400">
                    Scheduled for: {new Date(schedJob.scheduled_at).toLocaleTimeString()}
                  </div>
                  {schedJob.summary && (
                    <div className="grid grid-cols-3 gap-2 border-t border-zinc-800 pt-2 text-zinc-300">
                      <div>Succeeded: {schedJob.summary.succeeded}</div>
                      <div>HTTP Err: {schedJob.summary.http_error}</div>
                      <div>Offline: {schedJob.summary.tunnel_offline}</div>
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={handleClose}
                  className="cursor-pointer rounded-lg border border-zinc-700 px-4 py-2 text-zinc-300 hover:bg-zinc-800"
                >
                  Close
                </button>
                <button
                  type="button"
                  disabled={!primaryEvent || schedRunning}
                  onClick={handleScheduleReplay}
                  className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-zinc-950 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {schedRunning ? "Waiting for Scheduled Run..." : `Schedule in ${delaySec}s`}
                </button>
              </div>
            </>
          )}

          {/* BURST TEST TAB */}
          {tab === "burst" && (
            <>
              <p className="text-zinc-400">
                Fire concurrent copies of{" "}
                <code className="text-zinc-200">{primaryEvent?.id ?? "(select an event)"}</code> to
                test localhost idempotency via <code>POST /api/v1/events/:id/burst</code>.
              </p>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-zinc-400">Total Copies (1–100)</label>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    value={burstCount}
                    onChange={(e) => setBurstCount(Number(e.target.value))}
                    disabled={burstRunning}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none disabled:opacity-50"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-zinc-400">Concurrency (1–20)</label>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={burstConcurrency}
                    onChange={(e) => setBurstConcurrency(Number(e.target.value))}
                    disabled={burstRunning}
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none disabled:opacity-50"
                  />
                </div>
              </div>

              {burstError && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-rose-200">
                  <div>{burstError}</div>
                  {burstOffline && (
                    <code className="mt-1.5 block rounded bg-zinc-950 px-2 py-1 font-mono text-[11px] text-amber-300">
                      {cliConnectCmd}
                    </code>
                  )}
                </div>
              )}

              {burstJob && (
                <div className="space-y-2.5 rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="text-zinc-400">Job {burstJob.job_id}</span>
                    <span
                      className={
                        burstJob.status === "completed"
                          ? "text-emerald-300"
                          : burstJob.status === "failed"
                          ? "text-rose-300"
                          : "text-sky-300"
                      }
                    >
                      {burstJob.status} {burstJob.mode ? `(${burstJob.mode})` : ""}
                    </span>
                  </div>

                  {burstJob.summary && (
                    <>
                      <div className="flex flex-wrap gap-1.5 border-t border-zinc-800 pt-2">
                        {Object.entries(burstJob.summary.status_counts ?? {})
                          .sort(([a], [b]) => a.localeCompare(b))
                          .map(([code, cnt]) => (
                            <span
                              key={code}
                              className={`rounded border px-2 py-0.5 ${
                                Number(code) >= 200 && Number(code) < 400
                                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                                  : "border-amber-500/40 bg-amber-500/15 text-amber-300"
                              }`}
                            >
                              HTTP {code}: {cnt}
                            </span>
                          ))}
                        {burstJob.summary.timeout > 0 && (
                          <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-rose-300">
                            Timeout: {burstJob.summary.timeout}
                          </span>
                        )}
                        {burstJob.summary.tunnel_offline + burstJob.summary.skipped_offline > 0 && (
                          <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-rose-300">
                            Offline:{" "}
                            {burstJob.summary.tunnel_offline + burstJob.summary.skipped_offline}
                          </span>
                        )}
                      </div>

                      <div className="grid grid-cols-4 gap-2 border-t border-zinc-800 pt-2 text-zinc-300">
                        <div>Min: {burstJob.summary.min_latency_ms}ms</div>
                        <div>Avg: {burstJob.summary.avg_latency_ms}ms</div>
                        <div>P95: {burstJob.summary.p95_latency_ms}ms</div>
                        <div>Max: {burstJob.summary.max_latency_ms}ms</div>
                      </div>

                      <div className="text-zinc-500">
                        Dispatched {burstJob.summary.dispatched}/{burstJob.summary.requested} ·
                        Succeeded {burstJob.summary.succeeded} · Total{" "}
                        {burstJob.summary.total_duration_ms}ms
                      </div>
                    </>
                  )}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={handleClose}
                  className="cursor-pointer rounded-lg border border-zinc-700 px-4 py-2 text-zinc-300 hover:bg-zinc-800"
                >
                  Close
                </button>
                <button
                  type="button"
                  disabled={!primaryEvent || burstRunning}
                  onClick={handleRunBurst}
                  className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-zinc-950 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {burstRunning
                    ? "Running Burst Test..."
                    : `Run Burst (${burstCount}× @ ${burstConcurrency})`}
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
