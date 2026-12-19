"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  CLI_CONNECT_COMMAND,
  CLI_INSTALL_COMMAND,
  CLI_LOGIN_COMMAND,
  CLI_RELEASES_URL,
  copyToClipboard,
} from "@/lib/cli-install";

interface CliInstallCardProps {
  variant?: "default" | "compact";
  title?: string;
  description?: string;
  showNextSteps?: boolean;
  className?: string;
}

export default function CliInstallCard({
  variant = "default",
  title = "Install the HookTap CLI",
  description = "Tunnel live webhooks directly to localhost with offline buffering and instant replay.",
  showNextSteps = false,
  className = "",
}: CliInstallCardProps) {
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "failed">("idle");
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = useCallback(async () => {
    const ok = await copyToClipboard(CLI_INSTALL_COMMAND);
    setCopyStatus(ok ? "copied" : "failed");
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
    }
    timerRef.current = setTimeout(() => {
      setCopyStatus("idle");
      timerRef.current = null;
    }, 1800);
  }, []);

  const isCompact = variant === "compact";

  return (
    <div
      className={`rounded-xl border border-zinc-800 ${
        isCompact ? "bg-zinc-900/40 p-4" : "bg-zinc-900/60 p-5"
      } ${className}`.trim()}
    >
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2
              className={
                isCompact
                  ? "text-xs font-semibold text-zinc-200"
                  : "text-sm font-semibold text-zinc-100"
              }
            >
              {title}
            </h2>
            {description && (
              <p className={`mt-1 text-zinc-400 ${isCompact ? "text-xs" : "text-xs sm:text-sm"}`}>
                {description}
              </p>
            )}
          </div>
          {!isCompact && (
            <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[11px] text-emerald-300">
              macOS &amp; Linux
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2">
          <div className="min-w-0 flex-1 overflow-x-auto">
            <code className="block whitespace-nowrap font-mono text-xs text-emerald-300">
              {CLI_INSTALL_COMMAND}
            </code>
          </div>
          <button
            type="button"
            onClick={handleCopy}
            aria-label="Copy CLI install command"
            className="shrink-0 cursor-pointer rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs font-medium text-zinc-200 transition hover:bg-zinc-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60"
          >
            {copyStatus === "copied"
              ? "Copied"
              : copyStatus === "failed"
                ? "Copy failed"
                : "Copy"}
          </button>
          <span className="sr-only" aria-live="polite">
            {copyStatus === "copied"
              ? "CLI install command copied to clipboard"
              : copyStatus === "failed"
                ? "Could not copy command to clipboard"
                : ""}
          </span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-400">
          {showNextSteps ? (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-zinc-500">Then run</span>
              <code className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5 font-mono text-[11px] text-zinc-200">
                {CLI_LOGIN_COMMAND}
              </code>
              <span className="text-zinc-600" aria-hidden="true">
                →
              </span>
              <code className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5 font-mono text-[11px] text-zinc-200">
                {CLI_CONNECT_COMMAND}
              </code>
            </div>
          ) : (
            <span className="text-[11px] text-zinc-500">
              Verifies SHA256 checksum &amp; installs to{" "}
              <code className="font-mono text-zinc-400">~/.local/bin</code>
            </span>
          )}

          <a
            href={CLI_RELEASES_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="text-xs font-medium text-emerald-400 transition hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60"
          >
            Windows, .deb &amp; .rpm downloads →
          </a>
        </div>
      </div>
    </div>
  );
}
