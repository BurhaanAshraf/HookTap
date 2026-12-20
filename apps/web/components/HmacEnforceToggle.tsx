"use client";

import type { HMACProvider } from "@/lib/api";
import { canEnableHmacEnforce, getHmacEnforceExplanation } from "@/lib/hmac-enforce";

export interface HmacEnforceToggleProps {
  provider: HMACProvider | undefined;
  hasEffectiveSecret: boolean;
  enforced: boolean;
  onChange: (next: boolean) => void;
  id?: string;
}

export default function HmacEnforceToggle({
  provider,
  hasEffectiveSecret,
  enforced,
  onChange,
  id = "hmac-enforce-toggle",
}: HmacEnforceToggleProps) {
  const enabled = canEnableHmacEnforce(provider, hasEffectiveSecret);
  const checked = enabled && enforced;
  const explanation = getHmacEnforceExplanation(provider, hasEffectiveSecret);

  return (
    <div
      className={`rounded-lg border p-3 ${
        enabled
          ? "border-zinc-800 bg-zinc-950/60"
          : "border-zinc-800/70 bg-zinc-950/30 opacity-75"
      }`}
    >
      <label
        htmlFor={id}
        className={`flex items-start gap-2.5 ${enabled ? "cursor-pointer" : "cursor-not-allowed"}`}
      >
        <input
          id={id}
          type="checkbox"
          disabled={!enabled}
          checked={checked}
          onChange={(e) => onChange(e.target.checked)}
          className="mt-0.5 accent-emerald-500 disabled:cursor-not-allowed"
        />
        <span className="space-y-1">
          <span className="block font-medium text-zinc-200">Enforce HMAC verification</span>
          <span className="block text-[11px] leading-relaxed text-zinc-400">{explanation}</span>
        </span>
      </label>
    </div>
  );
}
