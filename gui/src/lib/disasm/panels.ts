export type View = "linear" | "hex" | "sections" | "graph" | "decompiler";
export const labels: Record<View, string> = { linear: "Linear View", hex: "Hex View", sections: "Sections", graph: "Graph", decompiler: "Decompiler" };
export function panel(module: { path: string; name: string }, view: View, address: string, name?: string) {
  const scoped = view === "graph" || view === "decompiler";
  const id = scoped ? `function:${module.path}:${address}:${view}` : `binary:${module.path}:${view}`;
  return { id, component: "disassembly", title: `${scoped ? name || address : module.name}: ${labels[view]}`, params: { address, name, request: crypto.randomUUID(), modulePath: module.path, view, panelId: id } };
}
