"use client";

import Link from "next/link";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import CliInstallCard from "@/components/CliInstallCard";
import DeviceApprovalCard from "@/components/DeviceApprovalCard";
import { getGitHubLoginURL, getMe, type AuthUser } from "@/lib/api";

function DeviceApprovalInner() {
  const searchParams = useSearchParams();
  const initialCode = (searchParams.get("code") ?? "").trim().toUpperCase();

  const [user, setUser] = useState<AuthUser | null>(null);
  const [loadingUser, setLoadingUser] = useState(true);

  useEffect(() => {
    getMe()
      .then((u) => setUser(u))
      .catch(() => setUser(null))
      .finally(() => setLoadingUser(false));
  }, []);

  const currentRelativePath = initialCode
    ? `/device?code=${encodeURIComponent(initialCode)}`
    : "/device";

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
          Confirm the device code displayed by{" "}
          <code className="rounded bg-zinc-950 px-1.5 py-0.5 text-zinc-200">hooktap login</code>.
        </p>

        {loadingUser ? (
          <p className="mt-6 text-sm text-zinc-500">Checking session...</p>
        ) : !user ? (
          <div className="mt-6 space-y-4">
            <p className="text-sm text-zinc-300">
              Sign in with GitHub first to authorize your CLI session. You will be redirected right
              back here to confirm or deny the request.
            </p>
            <a
              href={getGitHubLoginURL(currentRelativePath)}
              className="inline-flex w-full items-center justify-center rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400"
            >
              Sign in with GitHub
            </a>
          </div>
        ) : (
          <DeviceApprovalCard key={initialCode} user={user} initialCode={initialCode} />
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
