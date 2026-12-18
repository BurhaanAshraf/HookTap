"use client";

import { useMemo, useState } from "react";
import type { DeliveryAttempt } from "@/lib/api";
import {
  MAX_DIFF_BYTES,
  computeHeaderDiff,
  computeLineDiff,
  prettyPrintIfJSON,
} from "@/lib/diff";

interface DiffViewerProps {
  attempts: DeliveryAttempt[];
}

function attemptLabel(a: DeliveryAttempt, idx: number): string {
  const num = idx + 1;
  const code = a.response_status_code ? `HTTP ${a.response_status_code}` : a.status;
  const ts = new Date(a.attempted_at).toLocaleTimeString();
  return `#${num} · ${a.trigger_type} · ${code} · ${a.duration_ms}ms (${ts})`;
}

function statusPillClass(code?: number, status?: string): string {
  if (code !== undefined) {
    if (code >= 200 && code < 300) return "border-emerald-500/30 bg-emerald-500/15 text-emerald-300";
    if (code >= 300 && code < 400) return "border-sky-500/30 bg-sky-500/15 text-sky-300";
    if (code >= 400 && code < 500) return "border-amber-500/30 bg-amber-500/15 text-amber-300";
    return "border-rose-500/30 bg-rose-500/15 text-rose-300";
  }
  return status === "success"
    ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
    : "border-rose-500/30 bg-rose-500/15 text-rose-300";
}

export default function DiffViewer({ attempts }: DiffViewerProps) {
  // Default: Base = previous attempt (index 1), Compare = newest attempt (index 0).
  const [baseId, setBaseId] = useState<string>("");
  const [compareId, setCompareId] = useState<string>("");
  const [prettyJSON, setPrettyJSON] = useState(true);
  const [onlyHeaderChanges, setOnlyHeaderChanges] = useState(false);

  const resolvedBase = useMemo(() => {
    if (attempts.length === 0) return null;
    return attempts.find((a) => a.id === baseId) ?? attempts[Math.min(1, attempts.length - 1)];
  }, [attempts, baseId]);

  const resolvedCompare = useMemo(() => {
    if (attempts.length === 0) return null;
    return attempts.find((a) => a.id === compareId) ?? attempts[0];
  }, [attempts, compareId]);

  const headerDiff = useMemo(() => {
    if (!resolvedBase || !resolvedCompare) return [];
    const items = computeHeaderDiff(resolvedBase.response_headers, resolvedCompare.response_headers);
    return onlyHeaderChanges ? items.filter((i) => i.status !== "equal") : items;
  }, [resolvedBase, resolvedCompare, onlyHeaderChanges]);

  const leftBodyText = useMemo(() => {
    if (!resolvedBase) return "";
    if (resolvedBase.is_binary) return `[Binary response: ${resolvedBase.response_body_b64.length} base64 chars]`;
    if (resolvedBase.response_body.length > MAX_DIFF_BYTES) return resolvedBase.response_body;
    return prettyJSON ? prettyPrintIfJSON(resolvedBase.response_body) : resolvedBase.response_body;
  }, [resolvedBase, prettyJSON]);

  const rightBodyText = useMemo(() => {
    if (!resolvedCompare) return "";
    if (resolvedCompare.is_binary) return `[Binary response: ${resolvedCompare.response_body_b64.length} base64 chars]`;
    if (resolvedCompare.response_body.length > MAX_DIFF_BYTES) return resolvedCompare.response_body;
    return prettyJSON ? prettyPrintIfJSON(resolvedCompare.response_body) : resolvedCompare.response_body;
  }, [resolvedCompare, prettyJSON]);

  const bodyDiff = useMemo(() => {
    if (!resolvedBase || !resolvedCompare) return null;
    if (resolvedBase.is_binary || resolvedCompare.is_binary) {
      return {
        tooLarge: true,
        reason: "One or both attempts returned a binary response — showing raw summary.",
        rows: [],
      };
    }
    return computeLineDiff(leftBodyText, rightBodyText);
  }, [resolvedBase, resolvedCompare, leftBodyText, rightBodyText]);

  if (attempts.length < 2 || !resolvedBase || !resolvedCompare) {
    return (
      <div className="rounded-lg border border-dashed border-zinc-800 bg-zinc-950/60 p-6 text-center text-xs text-zinc-500">
        Record at least 2 delivery attempts (e.g., click <strong className="text-zinc-300">Replay</strong>) to compare responses side-by-side.
      </div>
    );
  }

  const latencyDelta = resolvedCompare.duration_ms - resolvedBase.duration_ms;

  return (
    <div className="space-y-4 rounded-lg border border-zinc-800 bg-zinc-950/80 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          Side-by-Side Response Diff
        </h3>
        <div className="flex items-center gap-2 text-xs">
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-zinc-400">
            <input
              type="checkbox"
              checked={prettyJSON}
              onChange={(e) => setPrettyJSON(e.target.checked)}
              className="accent-emerald-500"
            />
            Pretty JSON
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-zinc-400">
            <input
              type="checkbox"
              checked={onlyHeaderChanges}
              onChange={(e) => setOnlyHeaderChanges(e.target.checked)}
              className="accent-emerald-500"
            />
            Changed headers only
          </label>
        </div>
      </div>

      {/* Attempt Selectors */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div>
          <label className="mb-1 block text-[11px] font-medium text-zinc-500">
            Base Attempt (Left)
          </label>
          <select
            value={resolvedBase.id}
            onChange={(e) => setBaseId(e.target.value)}
            className="w-full rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-xs text-zinc-200"
          >
            {attempts.map((a, idx) => (
              <option key={a.id} value={a.id}>
                {attemptLabel(a, idx)}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="mb-1 block text-[11px] font-medium text-zinc-500">
            Compare Attempt (Right)
          </label>
          <select
            value={resolvedCompare.id}
            onChange={(e) => setCompareId(e.target.value)}
            className="w-full rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 font-mono text-xs text-zinc-200"
          >
            {attempts.map((a, idx) => (
              <option key={a.id} value={a.id}>
                {attemptLabel(a, idx)}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Status & Latency Summary */}
      <div className="grid grid-cols-1 gap-3 rounded-md border border-zinc-800 bg-zinc-900/60 p-3 text-xs md:grid-cols-3">
        <div className="flex items-center gap-2">
          <span className="text-zinc-500">Status:</span>
          <span className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${statusPillClass(resolvedBase.response_status_code, resolvedBase.status)}`}>
            {resolvedBase.response_status_code ?? resolvedBase.status}
          </span>
          <span className="text-zinc-500">→</span>
          <span className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${statusPillClass(resolvedCompare.response_status_code, resolvedCompare.status)}`}>
            {resolvedCompare.response_status_code ?? resolvedCompare.status}
          </span>
        </div>

        <div className="flex items-center gap-2 font-mono">
          <span className="font-sans text-zinc-500">Latency:</span>
          <span className="text-zinc-300">{resolvedBase.duration_ms}ms</span>
          <span className="text-zinc-500">→</span>
          <span className="text-zinc-300">{resolvedCompare.duration_ms}ms</span>
          <span
            className={`text-[11px] ${
              latencyDelta > 0
                ? "text-amber-300"
                : latencyDelta < 0
                ? "text-emerald-300"
                : "text-zinc-500"
            }`}
          >
            ({latencyDelta >= 0 ? `+${latencyDelta}ms` : `${latencyDelta}ms`})
          </span>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] text-zinc-400">
          <span className="font-sans text-xs text-zinc-500">Trigger:</span>
          <span>{resolvedBase.trigger_type}</span>
          <span>→</span>
          <span>{resolvedCompare.trigger_type}</span>
        </div>
      </div>

      {/* Headers Diff */}
      <div>
        <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
          Response Headers Diff
        </h4>
        {headerDiff.length === 0 ? (
          <p className="text-xs text-zinc-500">No header differences.</p>
        ) : (
          <div className="max-h-48 overflow-auto rounded-md border border-zinc-800">
            <table className="w-full text-left font-mono text-[11px]">
              <tbody className="divide-y divide-zinc-800/70">
                {headerDiff.map((item) => (
                  <tr
                    key={item.name}
                    className={
                      item.status === "added"
                        ? "bg-emerald-500/10"
                        : item.status === "removed"
                        ? "bg-rose-500/10"
                        : item.status === "changed"
                        ? "bg-amber-500/10"
                        : ""
                    }
                  >
                    <td className="w-1/4 px-2.5 py-1.5 text-zinc-400">{item.name}</td>
                    <td className="w-[37.5%] break-all px-2.5 py-1.5 text-zinc-300">
                      {item.leftValue || <span className="text-zinc-600">—</span>}
                    </td>
                    <td className="w-[37.5%] break-all px-2.5 py-1.5 text-zinc-200">
                      {item.rightValue || <span className="text-zinc-600">—</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Body Diff */}
      <div>
        <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
          Response Body Diff
        </h4>

        {bodyDiff?.tooLarge ? (
          <div className="space-y-2">
            <div className="rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
              {bodyDiff.reason}
            </div>
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
              <pre className="max-h-72 overflow-auto rounded border border-zinc-800 bg-zinc-900/70 p-2.5 font-mono text-[11px] text-zinc-300">
                {leftBodyText.length > MAX_DIFF_BYTES
                  ? `${leftBodyText.slice(0, MAX_DIFF_BYTES)}\n… (truncated at ${MAX_DIFF_BYTES / 1024} KiB for display)`
                  : leftBodyText || "(empty)"}
              </pre>
              <pre className="max-h-72 overflow-auto rounded border border-zinc-800 bg-zinc-900/70 p-2.5 font-mono text-[11px] text-zinc-200">
                {rightBodyText.length > MAX_DIFF_BYTES
                  ? `${rightBodyText.slice(0, MAX_DIFF_BYTES)}\n… (truncated at ${MAX_DIFF_BYTES / 1024} KiB for display)`
                  : rightBodyText || "(empty)"}
              </pre>
            </div>
          </div>
        ) : bodyDiff && bodyDiff.rows.length === 0 ? (
          <p className="text-xs text-zinc-500">Both responses have empty bodies.</p>
        ) : (
          <div className="max-h-80 overflow-auto rounded-md border border-zinc-800 font-mono text-[11px]">
            <table className="w-full table-fixed border-collapse">
              <tbody>
                {bodyDiff?.rows.map((row, idx) => {
                  const leftBg =
                    row.type === "removed" || row.type === "changed" ? "bg-rose-500/15 text-rose-200" : "text-zinc-300";
                  const rightBg =
                    row.type === "added" || row.type === "changed" ? "bg-emerald-500/15 text-emerald-200" : "text-zinc-300";
                  return (
                    <tr key={idx} className="border-b border-zinc-900">
                      <td className={`w-10 select-none px-1.5 py-0.5 text-right text-zinc-600 ${leftBg}`}>
                        {row.leftLineNo ?? ""}
                      </td>
                      <td className={`w-[calc(50%-2.5rem)] whitespace-pre-wrap break-all border-r border-zinc-800 px-2 py-0.5 ${leftBg}`}>
                        {row.leftText}
                      </td>
                      <td className={`w-10 select-none px-1.5 py-0.5 text-right text-zinc-600 ${rightBg}`}>
                        {row.rightLineNo ?? ""}
                      </td>
                      <td className={`w-[calc(50%-2.5rem)] whitespace-pre-wrap break-all px-2 py-0.5 ${rightBg}`}>
                        {row.rightText}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
