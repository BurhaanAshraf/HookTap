# Chunk 5 Debrief — Next.js `16.5.2` Full Web Inspector UI

## What Changed
- Built the Full Web Inspector Workspace at `apps/web/app/endpoints/[id]/page.tsx` with a live status bar (copyable ingress URL, CLI Online/Offline badge, `buffered_count`, SSE status, copyable `hooktap connect` command), split-pane layout, authenticated `EventSource` (`withCredentials: true`), visibility-aware 10s metadata polling, and keyboard shortcuts (`j`/`k`/`r`/`/`/`Escape`).
- Added modular Inspector components (`EventList`, `EventDetail`, `CurlBox`, `DiffViewer`, `ResignModal`, `BurstModal`) and pure utilities (`lib/curl.ts` POSIX-escaped cURL generator, `lib/diff.ts` bounded LCS line & header diff), plus live `ONLINE`/`OFFLINE`, `buffered_count`, and Inspector links on `/dashboard`.
- Added minimal backend support in `services/server/internal/db/repo.go` and `internal/handler/events.go` for `?hmac_verified=true|false` (`400` on invalid value) and owner-gated `?unmask=true` (`Cache-Control: no-store`), covered by `handler/events_test.go`.
- Configured ESLint 9 (`apps/web/eslint.config.mjs` with `eslint-config-next@16.5.2`) and cleaned up `react-hooks/set-state-in-effect` across Inspector, Dashboard, and QuickCaptureSandbox so `npm run lint && npm run typecheck && npm run build` passes with zero errors.

## Key Design Decisions & Why
- **Ref-mirrored filters & selection inside `EventSource` effect:** Reading `filtersRef` and `selectedIdRef` inside the SSE listener prevents stale closures without tearing down and reconnecting the `EventSource` whenever the user clicks an event or changes filters.
- **In-place SSE upsert + 200-event memory cap:** Updating existing `event.id` rows in-place ensures `buffered` → `delivered` transitions from Chunk 4 auto-drain reflect immediately without duplicating entries, while `.slice(0, 200)` prevents unbounded browser RAM growth.
- **Bounded zero-dependency LCS diff (`lib/diff.ts`):** Capping diffs at `256 KiB` per side, `2000` lines per side, and `2,000,000` DP cells prevents browser main-thread freezes on huge webhook responses while falling back cleanly to side-by-side raw views.
- **Chunk 5 vs. Chunk 6 boundary in `BurstModal`:** Client-side Bulk Replay runs against existing `POST /api/v1/events/:id/replay` (concurrency `3`, aborting immediately on `409 TUNNEL_OFFLINE` or modal close), while Scheduled Replay and Burst Test tabs are clearly marked as Chunk 6 Job Scheduler previews without adding premature backend endpoints.
- **Safe cURL generation (`lib/curl.ts`):** Omits `Host`, `Content-Length`, and RFC 9110 hop-by-hop headers (including `Connection`-nominated headers) and POSIX-escapes URL, headers, and body (`'` → `'\''`) so copied commands run out of the box.

## Failure Modes & Fixes
- **`eslint-config-next@16.5.2` `react-hooks/set-state-in-effect` violations:** ESLint flagged synchronous `setState` calls inside `useEffect` bodies across `/endpoints/[id]`, `/dashboard`, and pre-existing `QuickCaptureSandbox`. Refactored effects to settle state inside async `.then/.catch/.finally` callbacks or `queueMicrotask`, achieving 0 ESLint errors.
- **Cross-origin SSE auth cookies:** Authenticated `/api/v1/endpoints/:id/stream` requires `{ withCredentials: true }` on `EventSource` because web (`:3000`) and API (`:8080`/`:8081`) are on different origins; verified alongside `Cache-Control: no-store` on `?unmask=true`.
- **Stale responses on fast endpoint/event switches:** Every REST fetch uses an `AbortController` canceled on cleanup, and switching events automatically resets `unmaskHeaders` back to `false` so sensitive headers never stay exposed unintentionally.

## Self-Check Questions
1. Why must `/endpoints/[id]` mirror `filters` and `selectedId` into refs for its `EventSource` listener instead of adding them to the `useEffect` dependency array?
2. Why does `GET /api/v1/events/:id?unmask=true` set `Cache-Control: no-store` while keeping `masked_headers` metadata in the JSON response?
3. How does `lib/diff.ts` prevent a 1.5 MiB webhook response from freezing the browser tab when comparing two attempts?

## My Notes
