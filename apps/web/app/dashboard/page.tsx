"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import DashboardCliSetup from "@/components/DashboardCliSetup";
import HmacEnforceToggle from "@/components/HmacEnforceToggle";
import {
  createEndpoint,
  deleteEndpoint,
  getGitHubLoginURL,
  getMe,
  listEndpoints,
  logout,
  resolvePublicURL,
  type AuthUser,
  type CreateEndpointPayload,
  type Endpoint,
} from "@/lib/api";
import { canEnableHmacEnforce } from "@/lib/hmac-enforce";

export default function DashboardPage() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Create modal state
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [offlineStatusCode, setOfflineStatusCode] = useState<202 | 503>(202);
  const [hmacProvider, setHmacProvider] = useState<CreateEndpointPayload["hmac_provider"]>("none");
  const [hmacHeaderName, setHmacHeaderName] = useState("");
  const [hmacSecret, setHmacSecret] = useState("");
  const [hmacEnforce, setHmacEnforce] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getMe()
      .then(async (me) => {
        if (cancelled) return;
        setUser(me);
        if (me) {
          const eps = await listEndpoints();
          if (!cancelled) setEndpoints(eps);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load dashboard");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    setCreateError(null);
    try {
      const effectiveEnforce = canEnableHmacEnforce(hmacProvider, hmacSecret !== "") && hmacEnforce;
      const payload: CreateEndpointPayload = {
        name: name.trim(),
        offline_status_code: offlineStatusCode,
        hmac_provider: hmacProvider,
        hmac_enforce: effectiveEnforce,
      };
      if (slug.trim()) payload.slug = slug.trim().toLowerCase();
      if (hmacProvider === "generic" && hmacHeaderName.trim()) {
        payload.hmac_header_name = hmacHeaderName.trim();
      }
      if (hmacSecret) payload.hmac_secret = hmacSecret;

      const created = await createEndpoint(payload);
      setEndpoints((prev) => [created, ...prev]);
      setShowCreate(false);
      setName("");
      setSlug("");
      setOfflineStatusCode(202);
      setHmacProvider("none");
      setHmacHeaderName("");
      setHmacSecret("");
      setHmacEnforce(false);
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "Failed to create endpoint");
    } finally {
      setCreating(false);
    }
  }

  async function handleDelete(id: string) {
    try {
      await deleteEndpoint(id);
      setEndpoints((prev) => prev.filter((ep) => ep.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete endpoint");
    }
  }

  async function handleLogout() {
    await logout();
    setUser(null);
    setEndpoints([]);
  }

  async function copyURL(ep: Endpoint) {
    try {
      await navigator.clipboard.writeText(resolvePublicURL(ep.ingress_url));
      setCopiedId(ep.id);
      setTimeout(() => setCopiedId((prev) => (prev === ep.id ? null : prev)), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <main className="mx-auto min-h-screen max-w-5xl px-6 py-10">
      <header className="mb-8 flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-6">
        <div className="flex items-center gap-4">
          <Link href="/" className="text-lg font-bold text-zinc-50 hover:text-emerald-400">
            HookTap
          </Link>
          <span className="text-zinc-700">/</span>
          <span className="text-sm font-medium text-zinc-300">Dashboard</span>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <Link
            href="/device"
            className="rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-zinc-300 hover:bg-zinc-800"
          >
            CLI Login
          </Link>
          {user && (
            <>
              <span className="text-zinc-400">@{user.github_handle}</span>
              <button
                type="button"
                onClick={handleLogout}
                className="cursor-pointer rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-zinc-300 hover:bg-zinc-800"
              >
                Sign out
              </button>
            </>
          )}
        </div>
      </header>

      {loading ? (
        <p className="text-sm text-zinc-500">Loading dashboard...</p>
      ) : !user ? (
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-10 text-center">
          <h1 className="text-2xl font-bold text-zinc-50">Sign in to manage persistent endpoints</h1>
          <p className="mt-2 text-sm text-zinc-400">
            Authenticate with GitHub to create custom webhook slugs, configure encrypted HMAC secrets, and connect the HookTap CLI.
          </p>
          <a
            href={getGitHubLoginURL("/dashboard")}
            className="mt-6 inline-flex items-center rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400"
          >
            Sign in with GitHub
          </a>
        </div>
      ) : (
        <div className="space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-bold text-zinc-50">Webhook Endpoints</h1>
              <p className="mt-1 text-sm text-zinc-400">
                Connect any endpoint locally with{" "}
                <code className="rounded bg-zinc-900 px-1.5 py-0.5 text-zinc-200">
                  hooktap connect 3000 --endpoint &lt;slug&gt;
                </code>
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowCreate(true)}
              className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-400"
            >
              + New Endpoint
            </button>
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
              {error}
            </div>
          )}

          <DashboardCliSetup endpoints={endpoints} />

          {endpoints.length === 0 ? (
            <div className="rounded-xl border border-dashed border-zinc-800 bg-zinc-900/40 p-10 text-center text-sm text-zinc-400">
              No persistent endpoints yet. Click <strong className="text-zinc-200">+ New Endpoint</strong> to create your first one.
            </div>
          ) : (
            <div className="grid gap-4">
              {endpoints.map((ep) => (
                <div
                  key={ep.id}
                  className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <Link
                        href={`/endpoints/${ep.id}`}
                        className="text-base font-semibold text-zinc-100 hover:text-emerald-400"
                      >
                        {ep.name}
                      </Link>
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[11px] ${
                          ep.tunnel_online
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                            : "border-zinc-700 bg-zinc-950 text-zinc-400"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            ep.tunnel_online ? "bg-emerald-400" : "bg-zinc-500"
                          }`}
                        />
                        {ep.tunnel_online ? "ONLINE" : "OFFLINE"}
                      </span>
                      {ep.buffered_count > 0 && (
                        <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                          buffered: {ep.buffered_count}
                        </span>
                      )}
                      <span className="rounded-full border border-zinc-700 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-zinc-400">
                        offline: {ep.offline_status_code}
                      </span>
                      {ep.hmac_provider !== "none" && (
                        <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                          HMAC: {ep.hmac_provider} {ep.has_hmac_secret ? "✓" : "(no secret)"}
                          {ep.hmac_enforce ? " · enforced" : ""}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      <code className="font-mono text-xs text-emerald-300">
                        {resolvePublicURL(ep.ingress_url)}
                      </code>
                      <button
                        type="button"
                        onClick={() => copyURL(ep)}
                        className="cursor-pointer rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:bg-zinc-700"
                      >
                        {copiedId === ep.id ? "Copied" : "Copy"}
                      </button>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <Link
                      href={`/endpoints/${ep.id}`}
                      className="rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400"
                    >
                      Open Inspector →
                    </Link>
                    <button
                      type="button"
                      onClick={() => handleDelete(ep.id)}
                      className="cursor-pointer rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
                    >
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Create Endpoint Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-xl border border-zinc-800 bg-zinc-900 p-6">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-lg font-bold text-zinc-50">Create Webhook Endpoint</h2>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="cursor-pointer text-sm text-zinc-400 hover:text-zinc-200"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleCreate} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-zinc-400">Name</label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Stripe Billing Dev"
                  className="mt-1 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-zinc-400">
                  Custom Slug (optional, 8–63 lowercase DNS-safe chars)
                </label>
                <input
                  type="text"
                  value={slug}
                  onChange={(e) => setSlug(e.target.value)}
                  placeholder="stripe-dev (auto-generated if blank)"
                  className="mt-1 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-zinc-400">Offline Status</label>
                  <select
                    value={offlineStatusCode}
                    onChange={(e) => setOfflineStatusCode(Number(e.target.value) as 202 | 503)}
                    className="mt-1 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
                  >
                    <option value={202}>202 Accepted (Buffer)</option>
                    <option value={503}>503 Service Unavailable</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-400">HMAC Provider</label>
                  <select
                    value={hmacProvider}
                    onChange={(e) => {
                      const nextProvider = e.target.value as CreateEndpointPayload["hmac_provider"];
                      setHmacProvider(nextProvider);
                      if (nextProvider === "none") {
                        setHmacEnforce(false);
                      }
                    }}
                    className="mt-1 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
                  >
                    <option value="none">None</option>
                    <option value="stripe">Stripe</option>
                    <option value="github">GitHub</option>
                    <option value="razorpay">Razorpay</option>
                    <option value="generic">Generic</option>
                  </select>
                </div>
              </div>

              {hmacProvider === "generic" && (
                <div>
                  <label className="block text-xs font-medium text-zinc-400">HMAC Header Name</label>
                  <input
                    type="text"
                    value={hmacHeaderName}
                    onChange={(e) => setHmacHeaderName(e.target.value)}
                    placeholder="X-Webhook-Signature"
                    className="mt-1 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100"
                  />
                </div>
              )}

              {hmacProvider !== "none" && (
                <div>
                  <label className="block text-xs font-medium text-zinc-400">
                    Signing Secret (AES-256-GCM encrypted at rest, never shown again)
                  </label>
                  <input
                    type="password"
                    value={hmacSecret}
                    onChange={(e) => {
                      setHmacSecret(e.target.value);
                      if (e.target.value === "") {
                        setHmacEnforce(false);
                      }
                    }}
                    placeholder="whsec_..."
                    className="mt-1 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100"
                  />
                </div>
              )}

              <HmacEnforceToggle
                id="create-hmac-enforce-toggle"
                provider={hmacProvider}
                hasEffectiveSecret={hmacSecret !== ""}
                enforced={hmacEnforce}
                onChange={setHmacEnforce}
              />

              {createError && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  {createError}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                  className="cursor-pointer rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-300 hover:bg-zinc-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-60"
                >
                  {creating ? "Creating..." : "Create Endpoint"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </main>
  );
}
