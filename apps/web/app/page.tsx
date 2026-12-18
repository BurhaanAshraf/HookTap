export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-4xl flex-col items-center justify-center px-6 py-16 text-center">
      <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-zinc-800 bg-zinc-900/80 px-3 py-1 text-xs font-medium text-emerald-400">
        <span className="h-2 w-2 rounded-full bg-emerald-400" />
        HookTap v1 Shell Ready
      </div>
      <h1 className="text-4xl font-bold tracking-tight text-zinc-50 sm:text-5xl">
        Webhook Tunnel, Live Inspector &amp; Replay Gateway
      </h1>
      <p className="mt-4 max-w-2xl text-base text-zinc-400">
        Capture exact raw webhook bytes, stream live events over SSE, tunnel to{" "}
        <code className="rounded bg-zinc-900 px-1.5 py-0.5 text-zinc-200">
          localhost
        </code>
        , buffer offline traffic, and replay with HMAC re-signing.
      </p>
      <div className="mt-8 rounded-lg border border-zinc-800 bg-zinc-900/60 px-5 py-3 font-mono text-sm text-zinc-300">
        hooktap connect 3000
      </div>
    </main>
  );
}
