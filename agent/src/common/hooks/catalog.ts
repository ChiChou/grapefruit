import type { PinInfo, PinNode, PinChange } from "../pins.js";

export interface Entry {
  start(): void;
  stop(): void;
  status(): boolean;
  available(): boolean;
}
export type Node = ({ id: string; label?: string; capture?: boolean } & ({ entry: Entry } | { children: Node[] | (() => Node[]); refresh?: () => void }));

export function catalog(roots: Node[]) {
  const index = new Map<string, Node>();
  const register = (node: Node) => {
    if (index.has(node.id) && index.get(node.id) !== node) throw new Error(`Duplicate hook: ${node.id}`);
    index.set(node.id, node);
    if ("children" in node && Array.isArray(node.children)) node.children.forEach(register);
  };
  roots.forEach(register);
  const resolve = (id: string) => {
    if (!index.has(id)) tree();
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
  const inspect = (node: Node): PinNode => {
    if ("entry" in node) {
      const active = node.entry.status();
      let available = false;
      try { available = node.entry.available(); } catch { /* Runtime may be absent. */ }
      return { id: node.id, label: node.label, capture: node.capture, active, available, state: active ? "on" : "off", count: Number(available || active), activeCount: Number(active) };
    }
    const nodes = children(node).map(inspect);
    const count = nodes.reduce((sum, child) => sum + child.count, 0);
    const activeCount = nodes.reduce((sum, child) => sum + child.activeCount, 0);
    return { id: node.id, label: node.label, children: nodes, count, activeCount, active: activeCount > 0, available: nodes.some((child) => child.available), state: !activeCount ? "off" : activeCount === count ? "on" : "mixed" };
  };
  function tree() { return roots.map(inspect); }
  function refresh() {
    const visit = (node: Node) => { if ("children" in node) { node.refresh?.(); children(node).forEach(visit); } };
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
  function set(id: string, enabled: boolean): PinChange {
    const node = resolve(id);
    const result: PinChange = { changed: [], skipped: [], errors: [] };
    for (const leaf of leaves(node)) {
      const { entry } = leaf;
      if (entry.status() === enabled) continue;
      try {
        if (enabled && !entry.available()) { result.skipped.push(leaf.id); continue; }
        if (enabled) entry.start(); else entry.stop();
        if (entry.status() !== enabled) throw new Error(enabled ? "No hooks installed" : "Hook is still active");
        result.changed.push(leaf.id);
      } catch (error) {
        result.errors.push({ id: leaf.id, message: String(error) });
      }
    }
    return result;
  }
  function toggle(id: string, enabled: boolean) {
    const result = set(id, enabled);
    if (result.errors.length) throw new Error(result.errors.map((error) => `${error.id}: ${error.message}`).join("\n"));
    if (result.skipped.length && "entry" in resolve(id)) throw new Error(`Hook unavailable: ${id}`);
  }
  return {
    tree, refresh, list, set,
    start: (id: string) => toggle(id, true),
    stop: (id: string) => toggle(id, false),
    active: (id: string) => inspect(resolve(id)).active,
    available: (id: string) => inspect(resolve(id)).available,
    snapshot: () => roots.flatMap(leaves).filter((node) => node.entry.status()).map((node) => ({ type: "builtin" as const, id: node.id })),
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
