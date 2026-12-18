"use client";

import { useMemo, useState } from "react";
import type { Endpoint, EventDetail } from "@/lib/api";
import { buildCurlCommand } from "@/lib/curl";

interface CurlBoxProps {
  endpoint: Endpoint;
  event: EventDetail;
  isUnmasked: boolean;
}

export default function CurlBox({ endpoint, event, isUnmasked }: CurlBoxProps) {
  const [copied, setCopied] = useState(false);

  const command = useMemo(() => buildCurlCommand(endpoint, event), [endpoint, event]);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard API may be unavailable in non-HTTPS contexts
    }
  }

  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-950/90 p-3.5">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Copy as cURL
          </h3>
          {event.masked_headers.length > 0 && !isUnmasked && (
            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
              Masked headers use [MASKED]
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={handleCopy}
          className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs font-medium text-zinc-200 transition hover:bg-zinc-700"
        >
          {copied ? "Copied!" : "Copy cURL"}
        </button>
      </div>
      <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-zinc-200">
        {command}
      </pre>
    </div>
  );
}
