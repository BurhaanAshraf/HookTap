"use client";

import { useEffect, useRef, useState } from "react";
import { ApiError, replayEvent, type Endpoint, type EventSummary } from "@/lib/api";

interface BurstModalProps {
  endpoint: Endpoint;
  selectedEvents: EventSummary[];
  activeEvent: EventSummary | null;
  onClose: () => void;
  onBulkComplete: () => void;
}

type ModalTab = "bulk" | "scheduled" | "burst";

interface BulkItemResult {
  eventId: string;
  status: "ok" | "error";
  detail: string;
}

export default function BurstModal({
  endpoint,
  selectedEvents,
  activeEvent,
  onClose,
  onBulkComplete,
}: BurstModalProps) {
  const [tab, setTab] = useState<ModalTab>("bulk");
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<BulkItemResult[]>([]);
  const [abortMsg, setAbortMsg] = useState<string | null>(null);

  // Preview state for Chunk 6 Scheduler tabs
  const [delaySec, setDelaySec] = useState(10);
  const [burstCount, setBurstCount] = useState(20);
  const [burstConcurrency, setBurstConcurrency] = useState(5);

  const abortCtrlRef = useRef<AbortController | null>(null);

  // Abort any in-flight bulk replays immediately if the modal closes or unmounts.
  useEffect(() => {
    return () => {
      abortCtrlRef.current?.abort();
    };
  }, []);

  const targetEvents =
    selectedEvents.length > 0 ? selectedEvents : activeEvent ? [activeEvent] : [];

  async function handleRunBulk() {
    if (targetEvents.length === 0 || running) return;
    setRunning(true);
    setResults([]);
    setAbortMsg(null);

    const ctrl = new AbortController();
    abortCtrlRef.current = ctrl;

    const queue = [...targetEvents];
    let offlineAborted = false;
    const concurrency = Math.min(3, queue.length);

    async function worker() {
      while (queue.length > 0 && !ctrl.signal.aborted) {
        const ev = queue.shift();
        if (!ev) break;
        try {
          const att = await replayEvent(ev.id, undefined, ctrl.signal);
          if (ctrl.signal.aborted) return;
          setResults((prev) => [
            ...prev,
            {
              eventId: ev.id,
              status: att.status === "success" ? "ok" : "error",
              detail: `${att.response_status_code ?? att.status} (${att.duration_ms}ms)`,
            },
          ]);
        } catch (err) {
          if (ctrl.signal.aborted) return;
          if (err instanceof ApiError && err.status === 409 && err.code === "TUNNEL_OFFLINE") {
            offlineAborted = true;
            setAbortMsg(
              `Aborted remaining items: tunnel is offline (409 TUNNEL_OFFLINE). Run: hooktap connect 3000 --endpoint ${endpoint.slug}`
            );
            ctrl.abort();
            return;
          }
          setResults((prev) => [
            ...prev,
            {
              eventId: ev.id,
              status: "error",
              detail: err instanceof Error ? err.message : "Replay failed",
            },
          ]);
        }
      }
    }

    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    abortCtrlRef.current = null;
    setRunning(false);
    if (!offlineAborted) {
      onBulkComplete();
    }
  }

  function handleClose() {
    abortCtrlRef.current?.abort();
    onClose();
  }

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
          {tab === "bulk" && (
            <>
              <p className="text-zinc-400">
                Replay{" "}
                <strong className="text-zinc-200">
                  {targetEvents.length} {targetEvents.length === 1 ? "event" : "events"}
                </strong>{" "}
                through the active CLI tunnel (bounded concurrency 3; stops immediately if tunnel goes
                offline). Select multiple events in the left pane to bulk replay.
              </p>

              {abortMsg && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-amber-200">
                  {abortMsg}
                </div>
              )}

              {results.length > 0 && (
                <div className="max-h-48 overflow-y-auto rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-[11px]">
                  {results.map((r) => (
                    <div key={r.eventId} className="flex items-center justify-between py-1">
                      <span className="truncate text-zinc-400">{r.eventId}</span>
                      <span className={r.status === "ok" ? "text-emerald-300" : "text-rose-300"}>
                        {r.detail}
                      </span>
                    </div>
                  ))}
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
                  disabled={running || targetEvents.length === 0}
                  onClick={handleRunBulk}
                  className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50"
                >
                  {running
                    ? `Replaying (${results.length}/${targetEvents.length})...`
                    : `Replay ${targetEvents.length} Event${targetEvents.length === 1 ? "" : "s"}`}
                </button>
              </div>
            </>
          )}

          {tab === "scheduled" && (
            <>
              <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-sky-200">
                <strong>Requires Chunk 6 Job Scheduler:</strong> Delayed replay via{" "}
                <code>POST /api/v1/events/:id/schedule-replay</code> will be enabled once the
                Distributed Job Scheduler integration is wired in Chunk 6.
              </div>
              <div>
                <label className="mb-1 block text-zinc-400">Delay (seconds)</label>
                <input
                  type="number"
                  min={1}
                  max={86400}
                  value={delaySec}
                  onChange={(e) => setDelaySec(Number(e.target.value))}
                  disabled
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-zinc-500"
                />
              </div>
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
                  disabled
                  className="cursor-not-allowed rounded-lg bg-zinc-800 px-4 py-2 font-semibold text-zinc-500"
                >
                  Schedule Replay (Chunk 6)
                </button>
              </div>
            </>
          )}

          {tab === "burst" && (
            <>
              <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-sky-200">
                <strong>Requires Chunk 6 Job Scheduler:</strong> Idempotency burst testing via{" "}
                <code>POST /api/v1/events/:id/burst</code> will be enabled in Chunk 6.
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-zinc-400">Total Copies (1–100)</label>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    value={burstCount}
                    onChange={(e) => setBurstCount(Number(e.target.value))}
                    disabled
                    className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-zinc-500"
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
                    disabled
                    className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-zinc-500"
                  />
                </div>
              </div>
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
                  disabled
                  className="cursor-not-allowed rounded-lg bg-zinc-800 px-4 py-2 font-semibold text-zinc-500"
                >
                  Run Burst Test (Chunk 6)
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
