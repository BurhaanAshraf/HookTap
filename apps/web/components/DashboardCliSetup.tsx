"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { Endpoint } from "@/lib/api";
import {
  CLI_RELEASES_URL,
  CLI_SETUP_STEPS,
  copyToClipboard,
  shouldShowDashboardCliSetup,
} from "@/lib/cli-install";

interface DashboardCliSetupProps {
  endpoints: readonly Pick<Endpoint, "tunnel_online">[];
}

export default function DashboardCliSetup({ endpoints }: DashboardCliSetupProps) {
  const [copiedStep, setCopiedStep] = useState<number | null>(null);
  const [failedStep, setFailedStep] = useState<number | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = useCallback(async (step: number, command: string) => {
    const ok = await copyToClipboard(command);
    if (ok) {
      setCopiedStep(step);
      setFailedStep(null);
    } else {
      setFailedStep(step);
      setCopiedStep(null);
    }
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
    }
    timerRef.current = setTimeout(() => {
      setCopiedStep(null);
      setFailedStep(null);
      timerRef.current = null;
    }, 1800);
  }, []);

  if (!shouldShowDashboardCliSetup(endpoints)) {
    return null;
  }

  return (
    <section
      aria-label="Connect HookTap CLI tunnel"
      className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5"
    >
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-zinc-500" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-zinc-100">
              No active CLI tunnel connected
            </h2>
          </div>
          <p className="mt-1 text-xs text-zinc-400">
            Install the CLI and connect your local dev server in three steps — this guide hides automatically once a tunnel is online.
          </p>
        </div>

        <a
          href={CLI_RELEASES_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="text-xs font-medium text-emerald-400 transition hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60"
        >
          Windows, .deb &amp; .rpm downloads →
        </a>
      </div>

      <ol className="space-y-2.5">
        {CLI_SETUP_STEPS.map(({ step, label, command, copyLabel }) => {
          const isCopied = copiedStep === step;
          const isFailed = failedStep === step;
          return (
            <li
              key={step}
              className="flex flex-col gap-1.5 rounded-lg border border-zinc-800/90 bg-zinc-950/90 p-3 sm:flex-row sm:items-center sm:gap-3"
            >
              <div className="flex shrink-0 items-center gap-2 sm:w-48">
                <span className="inline-flex h-5 w-5 items-center justify-center rounded-full border border-emerald-500/30 bg-emerald-500/10 font-mono text-[11px] font-semibold text-emerald-300">
                  {step}
                </span>
                <span className="text-xs font-medium text-zinc-300">{label}</span>
              </div>

              <div className="flex min-w-0 flex-1 items-center gap-2">
                <div className="min-w-0 flex-1 overflow-x-auto">
                  <code className="block whitespace-nowrap font-mono text-xs text-emerald-300">
                    {command}
                  </code>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy(step, command)}
                  aria-label={copyLabel}
                  className="shrink-0 cursor-pointer rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs font-medium text-zinc-200 transition hover:bg-zinc-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60"
                >
                  {isCopied ? "Copied" : isFailed ? "Copy failed" : "Copy"}
                </button>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
