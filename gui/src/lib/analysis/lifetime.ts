import * as store from "./store";

const key = "file-workspace-owners";
const owners = new Map<string, string>();
try {
  const saved: unknown = JSON.parse(sessionStorage.getItem(key) ?? "[]");
  if (Array.isArray(saved)) for (const pair of saved) {
    if (Array.isArray(pair) && pair.length === 2 && pair.every((value) => typeof value === "string")) owners.set(pair[0], pair[1]);
  }
} catch { /* Storage is optional. */ }

function persist() {
  try { sessionStorage.setItem(key, JSON.stringify([...owners])); } catch { /* Storage is optional. */ }
}

export function retain(owner: string, id: string) {
  const previous = owners.get(owner);
  owners.set(owner, id);
  persist();
  if (previous && previous !== id) void reclaim(previous);
}

export function sync(scope: string, entries: [string, string][]) {
  const next = new Map(entries.map(([owner, id]) => [scope + owner, id]));
  const removed = new Set<string>();
  for (const [owner, id] of owners) if (owner.startsWith(scope) && !next.has(owner)) { owners.delete(owner); removed.add(id); }
  for (const [owner, id] of next) retain(owner, id);
  persist();
  for (const id of removed) void reclaim(id);
}

async function reclaim(id: string) {
  if (![...owners.values()].includes(id)) await store.discard(id);
}
