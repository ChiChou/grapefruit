import type { PinInfo, PinNode, PinChange } from "../pins.js";

export interface Entry {
  start(): void;
  stop(): void;
  status(): boolean;
  available(): boolean;
}
export type Node = ({ id: string; label?: string; capture?: boolean } & ({ entry: Entry } | { children: Node[] | (() => Node[]); refresh?: () => void; loaded?: () => boolean }));

export function catalog(roots: Node[]) {
  const paused = new Set<string>();
  const index = new Map<string, Node>();
  const register = (node: Node) => {
    if (index.has(node.id) && index.get(node.id) !== node) throw new Error(`Duplicate hook: ${node.id}`);
    index.set(node.id, node);
    if ("children" in node && Array.isArray(node.children)) node.children.forEach(register);
  };
  roots.forEach(register);
  const resolve = (id: string) => {
    if (!index.has(id)) {
      const visit = (node: Node): void => {
        if ("children" in node && (id.startsWith(node.id + "/") || Array.isArray(node.children))) children(node).forEach(visit);
      };
      roots.forEach(visit);
    }
    const node = index.get(id);
    if (!node) throw new Error(`Unknown hook: ${id}`);
    return node;
  };
  const children = (node: Extract<Node, { children: unknown }>) => {
    const nodes = typeof node.children === "function" ? node.children() : node.children;
    nodes.forEach(register);
    return nodes;
  };
  const leaves = (node: Node): Extract<Node, { entry: Entry }>[] => "entry" in node ? [node] : children(node).flatMap(leaves);
  const inspect = (node: Node, discover = false): PinNode => {
    if ("entry" in node) {
      const active = node.entry.status();
      let available = false;
      try { available = node.entry.available(); } catch { /* Runtime may be absent. */ }
      return { id: node.id, paused: !active && paused.has(node.id), label: node.label, capture: node.capture, active, available, state: active ? "on" : "off", count: Number(available || active), activeCount: Number(active) };
    }
    if (!discover && node.loaded && !node.loaded()) return { id: node.id, label: node.label, branch: true, loaded: false, count: 0, activeCount: 0, active: false, available: true, state: "off" };
    const nodes = children(node).map((child) => inspect(child, discover));
    const count = nodes.reduce((sum, child) => sum + child.count, 0);
    const activeCount = nodes.reduce((sum, child) => sum + child.activeCount, 0);
    return { id: node.id, label: node.label, branch: true, loaded: true, children: nodes, count, activeCount, active: activeCount > 0, available: nodes.some((child) => child.available), state: !activeCount ? "off" : activeCount === count ? "on" : "mixed" };
  };
  function tree() { return roots.map((node) => inspect(node)); }
  function refresh() {
    const visit = (node: Node) => { if ("children" in node) { if (node.loaded && !node.loaded()) return; node.refresh?.(); children(node).forEach(visit); } };
    roots.forEach(visit);
    return tree();
  }
  function list(): PinInfo[] {
    tree();
    return [...index.values()].filter((node) => !node.id.startsWith("group/")).map((node) => {
      const { id, active, available } = inspect(node);
      return { id, active, available };
    });
  }
  function apply(changes: { id: string; enabled: boolean }[]): PinChange {
    const desired = new Map<Extract<Node, { entry: Entry }>, boolean>();
    for (const change of changes) for (const leaf of leaves(resolve(change.id))) desired.set(leaf, change.enabled);
    const result: PinChange = { changed: [], skipped: [], errors: [] };
    for (const [leaf, enabled] of desired) {
      const { entry } = leaf;
      try {
        if (entry.status() !== enabled) {
          if (enabled && !entry.available()) { result.skipped.push(leaf.id); continue; }
          if (enabled) entry.start(); else entry.stop();
          if (entry.status() !== enabled) throw new Error(enabled ? "No hooks installed" : "Hook is still active");
          result.changed.push(leaf.id);
        }
        paused.delete(leaf.id);
      } catch (error) {
        result.errors.push({ id: leaf.id, message: String(error) });
      }
    }
    return result;
  }
  const set = (id: string, enabled: boolean) => apply([{ id, enabled }]);
  function enable(id: string, enabled: boolean): PinChange {
    const node = resolve(id);
    if (!("entry" in node)) throw new Error("Select an individual hook");
    const known = node.entry.status() || paused.has(id);
    if (!known) throw new Error("Hook has not been added");
    const result = set(id, enabled);
    if (!enabled && !node.entry.status()) paused.add(id);
    if (enabled && !node.entry.status()) paused.add(id);
    return result;
  }
  function toggle(id: string, enabled: boolean) {
    const result = set(id, enabled);
    if (result.errors.length) throw new Error(result.errors.map((error) => `${error.id}: ${error.message}`).join("\n"));
    if (result.skipped.length && "entry" in resolve(id)) throw new Error(`Hook unavailable: ${id}`);
  }
  return {
    tree, refresh, list, set, apply, enable,
    branch: (id: string) => inspect(resolve(id), true),
    start: (id: string) => toggle(id, true),
    stop: (id: string) => toggle(id, false),
    active: (id: string) => inspect(resolve(id)).active,
    available: (id: string) => inspect(resolve(id)).available,
    snapshot: () => { tree(); return [...index.values()].filter((node): node is Extract<Node, { entry: Entry }> => "entry" in node).filter((node) => node.entry.status()).map((node) => ({ type: "builtin" as const, id: node.id })); },
  };
}

export function listeners(install: () => { detach(): void }[], available: () => boolean): Entry {
  let active: { detach(): void }[] = [];
  return {
    available,
    status: () => active.length > 0,
    start() {
      if (active.length) return;
      if (!available()) throw new Error("Runtime unavailable");
      active = install();
      if (!active.length) throw new Error("No supported methods found");
    },
    stop() {
      const remaining = [];
      for (const hook of active) {
        try { hook.detach(); } catch { remaining.push(hook); }
      }
      active = remaining;
      if (remaining.length) throw new Error(`Could not detach ${remaining.length} hooks`);
    },
  };
}
