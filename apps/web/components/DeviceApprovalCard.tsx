"use client";

import Link from "next/link";
import { useState } from "react";
import { approveDeviceCode, denyDeviceCode, type AuthUser } from "@/lib/api";

export const DEVICE_APPROVAL_WARNING =
  "Only approve if you just ran hooktap login on a machine you control. This grants that machine access to your account's endpoints.";

export interface DeviceApprovalCardProps {
  user: Pick<AuthUser, "github_handle">;
  initialCode?: string;
  onApprove?: (
    userCode: string,
    tokenName: string
  ) => Promise<{ status: string; user_code: string }>;
  onDeny?: (userCode: string) => Promise<{ status: string; user_code: string }>;
}

export default function DeviceApprovalCard({
  user,
  initialCode = "",
  onApprove = approveDeviceCode,
  onDeny = denyDeviceCode,
}: DeviceApprovalCardProps) {
  const [userCode, setUserCode] = useState(initialCode.trim().toUpperCase());
  const [tokenName, setTokenName] = useState("");
  const [submitting, setSubmitting] = useState<"approve" | "deny" | null>(null);
  const [approvedCode, setApprovedCode] = useState<string | null>(null);
  const [deniedCode, setDeniedCode] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const normalizedDisplayCode = userCode.trim().toUpperCase();

  async function handleApprove(e: React.FormEvent) {
    e.preventDefault();
    if (!normalizedDisplayCode || submitting) return;
    setSubmitting("approve");
    setError(null);
    try {
      const res = await onApprove(normalizedDisplayCode, tokenName.trim());
      setApprovedCode(res.user_code);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to approve device code");
    } finally {
      setSubmitting(null);
    }
  }

  async function handleDeny() {
    if (!normalizedDisplayCode || submitting) return;
    setSubmitting("deny");
    setError(null);
    try {
      const res = await onDeny(normalizedDisplayCode);
      setDeniedCode(res.user_code);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to deny device code");
    } finally {
      setSubmitting(null);
    }
  }

  if (approvedCode) {
    return (
      <div className="mt-6 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-300">
        <p className="font-semibold">Device {approvedCode} approved!</p>
        <p className="mt-1 text-xs text-emerald-200/80">
          You can return to your terminal — <code className="font-mono">hooktap login</code> will
          finish automatically.
        </p>
        <Link
          href="/dashboard"
          className="mt-4 inline-block text-xs font-semibold text-emerald-300 underline hover:text-emerald-200"
        >
          Go to Dashboard →
        </Link>
      </div>
    );
  }

  if (deniedCode) {
    return (
      <div className="mt-6 rounded-lg border border-zinc-700 bg-zinc-950/70 p-4 text-sm text-zinc-200">
        <p className="font-semibold">Device {deniedCode} denied</p>
        <p className="mt-1 text-xs text-zinc-400">
          No CLI token was issued. If you did not initiate this login, you can safely close this
          page.
        </p>
        <Link
          href="/dashboard"
          className="mt-4 inline-block text-xs font-semibold text-emerald-300 underline hover:text-emerald-200"
        >
          Go to Dashboard →
        </Link>
      </div>
    );
  }

  return (
    <form onSubmit={handleApprove} className="mt-6 space-y-4">
      <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-xs text-zinc-400">
        Signed in as <strong className="text-zinc-200">@{user.github_handle}</strong>
      </div>

      <div
        role="alert"
        className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-3 text-xs leading-relaxed text-amber-200"
      >
        {DEVICE_APPROVAL_WARNING}
      </div>

      <div>
        <label htmlFor="user_code" className="block text-xs font-medium text-zinc-400">
          User Code
        </label>
        <input
          id="user_code"
          type="text"
          required
          value={userCode}
          onChange={(e) => setUserCode(e.target.value.toUpperCase())}
          placeholder="ABCD-EFGH"
          className="mt-1.5 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2.5 font-mono text-lg tracking-widest text-zinc-100 focus:border-emerald-500 focus:outline-none"
        />
      </div>

      <div>
        <label htmlFor="token_name" className="block text-xs font-medium text-zinc-400">
          Token Name (optional)
        </label>
        <input
          id="token_name"
          type="text"
          maxLength={64}
          value={tokenName}
          onChange={(e) => setTokenName(e.target.value)}
          placeholder="laptop-cli (defaults to cli)"
          className="mt-1.5 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-emerald-500 focus:outline-none"
        />
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 pt-1">
        <button
          type="button"
          onClick={() => void handleDeny()}
          disabled={submitting !== null || !normalizedDisplayCode}
          className="cursor-pointer rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-sm font-semibold text-rose-200 transition hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {submitting === "deny" ? "Denying..." : "Deny"}
        </button>
        <button
          type="submit"
          disabled={submitting !== null || !normalizedDisplayCode}
          className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {submitting === "approve" ? "Approving..." : "Approve"}
        </button>
      </div>
    </form>
  );
}
