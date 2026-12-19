"use client";

import Link from "next/link";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import CliInstallCard from "@/components/CliInstallCard";
import { approveDeviceCode, getGitHubLoginURL, getMe, type AuthUser } from "@/lib/api";

function DeviceApprovalInner() {
  const searchParams = useSearchParams();
  const initialCode = searchParams.get("code") ?? "";

  const [user, setUser] = useState<AuthUser | null>(null);
  const [loadingUser, setLoadingUser] = useState(true);
  const [userCode, setUserCode] = useState(initialCode.toUpperCase());
  const [deviceName, setDeviceName] = useState("cli");
  const [submitting, setSubmitting] = useState(false);
  const [approvedCode, setApprovedCode] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getMe()
      .then((u) => setUser(u))
      .catch(() => setUser(null))
      .finally(() => setLoadingUser(false));
  }, []);

  const currentRelativePath = userCode.trim()
    ? `/device?code=${encodeURIComponent(userCode.trim().toUpperCase())}`
    : "/device";

  async function handleApprove(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await approveDeviceCode(userCode, deviceName);
      setApprovedCode(res.user_code);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to approve device code");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-lg flex-col justify-center px-6 py-12">
      <div className="mb-6 flex items-center justify-between text-xs text-zinc-400">
        <Link href="/" className="font-semibold text-zinc-200 hover:text-emerald-400">
          ← HookTap Home
        </Link>
        <Link href="/dashboard" className="hover:text-zinc-200">
          Dashboard
        </Link>
      </div>

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-6">
        <h1 className="text-xl font-bold text-zinc-50">Authorize HookTap CLI</h1>
        <p className="mt-1.5 text-sm text-zinc-400">
          Confirm the device code displayed by <code className="rounded bg-zinc-950 px-1.5 py-0.5 text-zinc-200">hooktap login</code>.
        </p>

        {loadingUser ? (
          <p className="mt-6 text-sm text-zinc-500">Checking session...</p>
        ) : !user ? (
          <div className="mt-6 space-y-4">
            <p className="text-sm text-zinc-300">
              Sign in with GitHub first to authorize your CLI session. You will be redirected right back here.
            </p>
            <a
              href={getGitHubLoginURL(currentRelativePath)}
              className="inline-flex w-full items-center justify-center rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400"
            >
              Sign in with GitHub
            </a>
          </div>
        ) : approvedCode ? (
          <div className="mt-6 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-300">
            <p className="font-semibold">Device {approvedCode} approved!</p>
            <p className="mt-1 text-xs text-emerald-200/80">
              You can return to your terminal — <code className="font-mono">hooktap login</code> will finish automatically.
            </p>
            <Link
              href="/dashboard"
              className="mt-4 inline-block text-xs font-semibold text-emerald-300 underline hover:text-emerald-200"
            >
              Go to Dashboard →
            </Link>
          </div>
        ) : (
          <form onSubmit={handleApprove} className="mt-6 space-y-4">
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-xs text-zinc-400">
              Signed in as <strong className="text-zinc-200">@{user.github_handle}</strong>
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
                placeholder="ABCD-1234"
                className="mt-1.5 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2.5 font-mono text-lg tracking-widest text-zinc-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="device_name" className="block text-xs font-medium text-zinc-400">
                Token Label (optional)
              </label>
              <input
                id="device_name"
                type="text"
                value={deviceName}
                onChange={(e) => setDeviceName(e.target.value)}
                placeholder="laptop-cli"
                className="mt-1.5 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || !userCode.trim()}
              className="w-full cursor-pointer rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {submitting ? "Approving..." : "Approve CLI Login"}
            </button>
          </form>
        )}
      </div>

      <CliInstallCard
        variant="compact"
        title="Don't have the CLI installed yet?"
        description="Install hooktap in your terminal first, then run hooktap login to get a device code."
        className="mt-5"
      />
    </main>
  );
}

export default function DevicePage() {
  return (
    <Suspense fallback={<main className="p-12 text-center text-sm text-zinc-500">Loading...</main>}>
      <DeviceApprovalInner />
    </Suspense>
  );
}
