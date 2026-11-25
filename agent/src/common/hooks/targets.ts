import type { Entry, Node } from "./catalog.js";

export interface Definition {
  id: string;
  label: string;
  install(): { detach(): void }[];
}
export type Target = Definition | Definition[];

export function methods(id: string, discover: () => Target[]): Node {
  const entries = new Map<string, { definition: Definition; node: Node; live: { detach(): void }[]; available: boolean }>();
  let loaded = false;
  function refresh() {
    const found = discover().flat();
    for (const entry of entries.values()) entry.available = false;
    for (const definition of found) {
      const previous = entries.get(definition.id);
      if (previous) { previous.definition = definition; previous.available = true; continue; }
      const value = { definition, live: [] as { detach(): void }[], available: true, node: undefined as unknown as Node };
      const entry: Entry = {
        available: () => value.available,
        status: () => value.live.length > 0,
        start() {
          if (value.live.length) return;
          if (!value.available) throw new Error("Method unavailable");
          value.live = value.definition.install();
          if (!value.live.length) throw new Error("No hooks installed");
        },
        stop() {
          const remaining = [];
          for (const listener of value.live) { try { listener.detach(); } catch { remaining.push(listener); } }
          value.live = remaining;
          if (remaining.length) throw new Error("Failed to detach method");
        },
      };
      value.node = { id: `${id}/${definition.id}`, label: definition.label, entry };
      entries.set(definition.id, value);
    }
    loaded = true;
  }
  return { id, refresh, loaded: () => loaded, children: () => {
    if (!loaded) refresh();
    return [...entries.values()].map((entry) => entry.node);
  } };
}
