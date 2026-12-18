"use client";

import { useState } from "react";
import {
  ApiError,
  replayEvent,
  type DeliveryAttempt,
  type Endpoint,
  type EventDetail,
  type ReplayPayload,
} from "@/lib/api";
import { prettyPrintIfJSON } from "@/lib/diff";

interface ResignModalProps {
  endpoint: Endpoint;
  event: EventDetail;
  onClose: () => void;
  onSuccess: (attempt: DeliveryAttempt) => void;
}

export default function ResignModal({
  endpoint,
  event,
  onClose,
  onSuccess,
}: ResignModalProps) {
  const canResign = endpoint.hmac_provider !== "none" && endpoint.has_hmac_secret;

  const [bodyInput, setBodyInput] = useState<string>(
    event.is_binary ? event.body_b64 : event.body
  );
  const [headersInput, setHeadersInput] = useState<string>(() =>
    JSON.stringify(event.headers, null, 2)
  );
  const [resign, setResign] = useState<boolean>(canResign);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [offlineHint, setOfflineHint] = useState(false);

  const hasMaskedPlaceholder = Object.values(event.headers).some((vals) =>
    vals.some((v) => v === "[MASKED]")
  );

  function handleFormatJSON() {
    if (event.is_binary) return;
    setBodyInput((prev) => prettyPrintIfJSON(prev));
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setOfflineHint(false);

    let parsedHeaders: Record<string, string[]> | undefined;
    try {
      const obj = JSON.parse(headersInput) as Record<string, unknown>;
      if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
        throw new Error("Headers must be a JSON object mapping header names to string arrays");
      }
      parsedHeaders = Object.create(null) as Record<string, string[]>;
      for (const [k, v] of Object.entries(obj)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") {
          continue;
        }
        if (Array.isArray(v)) {
          parsedHeaders[k] = v.map(String);
        } else if (typeof v === "string") {
          parsedHeaders[k] = [v];
        } else {
          throw new Error(`Header "${k}" must be a string or string[]`);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid headers JSON");
      return;
    }

    const payload: ReplayPayload = {
      edited_headers: parsedHeaders,
      resign_with_secret: canResign && resign,
    };
    if (event.is_binary) {
      payload.edited_body_b64 = bodyInput.trim();
    } else {
      payload.edited_body = bodyInput;
    }

    setSubmitting(true);
    try {
      const attempt = await replayEvent(event.id, payload);
      onSuccess(attempt);
      onClose();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.code === "TUNNEL_OFFLINE") {
        setOfflineHint(true);
        setError("Tunnel is offline (409 TUNNEL_OFFLINE). Connect the CLI before replaying.");
      } else {
        setError(err instanceof Error ? err.message : "Edited replay failed");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Edit and Re-Sign Replay"
    >
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col rounded-xl border border-zinc-800 bg-zinc-900">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-4">
          <div>
            <h2 className="text-base font-bold text-zinc-50">Edit &amp; Re-Sign Replay</h2>
            <p className="text-xs text-zinc-400">
              Modify headers or payload and dispatch an <code className="text-zinc-300">edited_replay</code> attempt.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            ✕
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 space-y-4 overflow-y-auto p-5">
          {event.is_redacted && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">
              <strong className="font-semibold">Redacted payload warning:</strong> Fields in this
              event were replaced with <code className="text-amber-100">[REDACTED]</code> at ingress.
              Update redacted fields and enable HMAC re-signing with your test secret before replaying.
            </div>
          )}

          {hasMaskedPlaceholder && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">
              <strong className="font-semibold">Masked headers notice:</strong> One or more headers
              still contain <code className="text-amber-100">[MASKED]</code>. Click{" "}
              <strong>Reveal masked headers</strong> before opening this modal or edit those
              header values below before replaying.
            </div>
          )}

          {/* Body Editor */}
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <label className="text-xs font-medium text-zinc-300">
                {event.is_binary ? "Payload Body (Base64 — Binary Event)" : "Payload Body"}
              </label>
              {!event.is_binary && (
                <button
                  type="button"
                  onClick={handleFormatJSON}
                  className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-700"
                >
                  Format JSON
                </button>
              )}
            </div>
            <textarea
              rows={8}
              value={bodyInput}
              onChange={(e) => setBodyInput(e.target.value)}
              spellCheck={false}
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {/* Headers Editor */}
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-300">
              Headers (JSON map of string → string[])
            </label>
            <textarea
              rows={5}
              value={headersInput}
              onChange={(e) => setHeadersInput(e.target.value)}
              spellCheck={false}
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {/* HMAC Re-Sign Toggle */}
          <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3">
            <label
              className={`flex items-start gap-2.5 text-xs ${
                canResign ? "cursor-pointer text-zinc-200" : "cursor-not-allowed text-zinc-500"
              }`}
            >
              <input
                type="checkbox"
                checked={canResign && resign}
                disabled={!canResign}
                onChange={(e) => setResign(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <div>
                <div className="font-medium">
                  Re-sign payload with endpoint HMAC secret ({endpoint.hmac_provider})
                </div>
                {canResign ? (
                  <p className="mt-0.5 text-[11px] text-zinc-400">
                    Decrypts the stored AES-256-GCM secret server-side and generates a fresh signature
                    (including a new timestamp for Stripe).
                  </p>
                ) : (
                  <p className="mt-0.5 text-[11px] text-amber-300/90">
                    Configure an HMAC provider and signing secret in the Settings tab to enable re-signing.
                  </p>
                )}
              </div>
            </label>
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
              <div>{error}</div>
              {offlineHint && (
                <code className="mt-1.5 block rounded bg-zinc-950 px-2.5 py-1 font-mono text-[11px] text-amber-300">
                  hooktap connect 3000 --endpoint {endpoint.slug}
                </code>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-zinc-800 pt-3">
            <button
              type="button"
              onClick={onClose}
              className="cursor-pointer rounded-lg border border-zinc-700 px-4 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-60"
            >
              {submitting ? "Replaying..." : "Send Edited Replay"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
