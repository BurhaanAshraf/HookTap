"use client";

import type { RefObject } from "react";
import type { EventSummary } from "@/lib/api";

export interface EventFilters {
  method: string;
  delivery_state: string;
  hmac_verified: "" | "true" | "false";
  q: string;
}

interface EventListProps {
  events: EventSummary[];
  total: number;
  loading: boolean;
  selectedId: string | null;
  checkedIds: Set<string>;
  filters: EventFilters;
  hasPendingSearchEvents: boolean;
  searchInputRef: RefObject<HTMLInputElement | null>;
  onSelect: (id: string) => void;
  onToggleCheck: (id: string) => void;
  onClearChecks: () => void;
  onFiltersChange: (next: EventFilters) => void;
  onRefresh: () => void;
}

function methodBadgeClass(method: string): string {
  switch (method.toUpperCase()) {
    case "POST":
      return "border-emerald-500/30 bg-emerald-500/15 text-emerald-300";
    case "GET":
      return "border-sky-500/30 bg-sky-500/15 text-sky-300";
    case "PUT":
    case "PATCH":
      return "border-amber-500/30 bg-amber-500/15 text-amber-300";
    case "DELETE":
      return "border-rose-500/30 bg-rose-500/15 text-rose-300";
    default:
      return "border-zinc-700 bg-zinc-800 text-zinc-300";
  }
}

function deliveryStateClass(state: string): string {
  switch (state) {
    case "delivered":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
    case "buffered":
      return "border-amber-500/30 bg-amber-500/10 text-amber-300";
    case "failed":
      return "border-rose-500/30 bg-rose-500/10 text-rose-300";
    default:
      return "border-zinc-700 bg-zinc-900 text-zinc-400";
  }
}

export default function EventList({
  events,
  total,
  loading,
  selectedId,
  checkedIds,
  filters,
  hasPendingSearchEvents,
  searchInputRef,
  onSelect,
  onToggleCheck,
  onClearChecks,
  onFiltersChange,
  onRefresh,
}: EventListProps) {
  const hasActiveFilters =
    filters.method !== "" ||
    filters.delivery_state !== "" ||
    filters.hmac_verified !== "" ||
    filters.q !== "";

  return (
    <div className="flex h-full flex-col rounded-xl border border-zinc-800 bg-zinc-900/50">
      {/* Header & Filters */}
      <div className="space-y-2.5 border-b border-zinc-800 p-3.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Events ({events.length}
              {total > events.length ? ` / ${total}` : ""})
            </h2>
            {checkedIds.size > 0 && (
              <button
                type="button"
                onClick={onClearChecks}
                className="cursor-pointer rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300 hover:bg-emerald-500/25"
              >
                {checkedIds.size} selected · Clear
              </button>
            )}
          </div>
          <span className="font-mono text-[10px] text-zinc-500">j/k nav · / search</span>
        </div>

        {/* Search Input */}
        <div className="relative">
          <input
            ref={searchInputRef}
            type="text"
            value={filters.q}
            onChange={(e) => onFiltersChange({ ...filters, q: e.target.value })}
            placeholder="Search path, query, content-type, or body (press /)"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
          />
          {filters.q && (
            <button
              type="button"
              onClick={() => onFiltersChange({ ...filters, q: "" })}
              className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer text-xs text-zinc-500 hover:text-zinc-300"
              aria-label="Clear search"
            >
              ✕
            </button>
          )}
        </div>

        {/* Dropdown Filters */}
        <div className="grid grid-cols-3 gap-2">
          <select
            aria-label="Filter by HTTP method"
            value={filters.method}
            onChange={(e) => onFiltersChange({ ...filters, method: e.target.value })}
            className="rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-300"
          >
            <option value="">All Methods</option>
            <option value="POST">POST</option>
            <option value="GET">GET</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
            <option value="DELETE">DELETE</option>
          </select>

          <select
            aria-label="Filter by delivery state"
            value={filters.delivery_state}
            onChange={(e) => onFiltersChange({ ...filters, delivery_state: e.target.value })}
            className="rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-300"
          >
            <option value="">All States</option>
            <option value="delivered">Delivered</option>
            <option value="buffered">Buffered</option>
            <option value="failed">Failed</option>
            <option value="captured">Captured</option>
          </select>

          <select
            aria-label="Filter by HMAC verification"
            value={filters.hmac_verified}
            onChange={(e) =>
              onFiltersChange({
                ...filters,
                hmac_verified: e.target.value as EventFilters["hmac_verified"],
              })
            }
            className="rounded-md border border-zinc-800 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-300"
          >
            <option value="">All HMAC</option>
            <option value="true">HMAC Valid</option>
            <option value="false">HMAC Invalid</option>
          </select>
        </div>

        {hasPendingSearchEvents && (
          <button
            type="button"
            onClick={onRefresh}
            className="w-full cursor-pointer rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            New live events arrived — click to refresh search results
          </button>
        )}
      </div>

      {/* Event Rows */}
      <div className="flex-1 overflow-y-auto">
        {loading && events.length === 0 ? (
          <div className="flex h-48 items-center justify-center text-xs text-zinc-500">
            Loading events...
          </div>
        ) : events.length === 0 ? (
          <div className="flex h-48 flex-col items-center justify-center p-6 text-center text-xs text-zinc-500">
            {hasActiveFilters ? (
              <>
                <p>No events match the current filters.</p>
                <button
                  type="button"
                  onClick={() =>
                    onFiltersChange({ method: "", delivery_state: "", hmac_verified: "", q: "" })
                  }
                  className="mt-2 cursor-pointer text-emerald-400 hover:underline"
                >
                  Reset filters
                </button>
              </>
            ) : (
              <>
                <p className="text-zinc-400">Waiting for incoming webhooks...</p>
                <p className="mt-1 text-[11px] text-zinc-600">
                  Incoming requests stream here live via SSE without refreshing.
                </p>
              </>
            )}
          </div>
        ) : (
          <ul className="divide-y divide-zinc-800/80">
            {events.map((ev) => {
              const active = ev.id === selectedId;
              const checked = checkedIds.has(ev.id);
              return (
                <li
                  key={ev.id}
                  className={`flex items-start gap-2 px-3 py-2.5 transition ${
                    active ? "bg-zinc-800/90" : "hover:bg-zinc-800/40"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => onToggleCheck(ev.id)}
                    aria-label={`Select event ${ev.id}`}
                    className="mt-1 cursor-pointer accent-emerald-500"
                  />
                  <button
                    type="button"
                    onClick={() => onSelect(ev.id)}
                    className="min-w-0 flex-1 cursor-pointer text-left"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span
                          className={`inline-block shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${methodBadgeClass(
                            ev.method
                          )}`}
                        >
                          {ev.method}
                        </span>
                        <span className="truncate font-mono text-xs text-zinc-200">
                          {ev.subpath || "/"}
                          {ev.query_string ? `?${ev.query_string}` : ""}
                        </span>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-zinc-500">
                        {new Date(ev.received_at).toLocaleTimeString()}
                      </span>
                    </div>

                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px]">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-medium ${deliveryStateClass(
                          ev.delivery_state
                        )}`}
                      >
                        {ev.delivery_state}
                      </span>

                      {ev.hmac_verified === true && (
                        <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-medium text-emerald-300">
                          ✓ HMAC
                        </span>
                      )}
                      {ev.hmac_verified === false && (
                        <span className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-medium text-rose-300">
                          ✕ HMAC
                        </span>
                      )}
                      {ev.is_redacted && (
                        <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
                          REDACTED
                        </span>
                      )}
                      <span className="text-zinc-500">{ev.body_size_bytes} B</span>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
