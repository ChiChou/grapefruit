import { useSyncExternalStore } from "react";
import type { ColumnSizingState, OnChangeFn } from "@tanstack/react-table";

const empty: ColumnSizingState = {};
const stores = new Map<string, ReturnType<typeof store>>();

function store(name: string, defaults: ColumnSizingState) {
  const key = `igf:columns:v1:${name}`;
  let value = defaults;
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(key) ?? "null");
    if (saved && typeof saved === "object" && !Array.isArray(saved)) {
      const sizes = Object.entries(saved).filter(([, width]) => typeof width === "number" && Number.isFinite(width) && width > 0 && width <= 10000);
      value = { ...defaults, ...Object.fromEntries(sizes) };
    }
  } catch { /* Keep defaults when browser storage is unavailable or malformed. */ }
  const listeners = new Set<() => void>();
  const update: OnChangeFn<ColumnSizingState> = (next) => {
    value = typeof next === "function" ? next(value) : next;
    try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* Resizing still works without persistence. */ }
    listeners.forEach((listener) => listener());
  };
  return {
    snapshot: () => value,
    subscribe: (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; },
    update,
  };
}

export function useColumnSizing(name: string, defaults: ColumnSizingState = empty) {
  let entry = stores.get(name);
  if (!entry) { entry = store(name, defaults); stores.set(name, entry); }
  return [useSyncExternalStore(entry.subscribe, entry.snapshot), entry.update] as const;
}
