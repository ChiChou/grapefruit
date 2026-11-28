import dagre from "@dagrejs/dagre";
import type { Archive } from "./keyed-archive.ts";

export const limit = 400;
export const edgeLimit = 1000;
export function neighbors(archive: Archive, id: number, classes: boolean) {
  const node = archive.nodes[id];
  if (!node) return [];
  return [...new Set([...node.fields.flatMap((field) => field.target === undefined ? [] : [field.target]), ...node.incoming])]
    .filter((next) => next !== id && (classes || !archive.nodes[next].type.startsWith("Class /")));
}
export function expand(archive: Archive, ids: number[], selected: number, classes: boolean) {
  const unique = [...new Set([...ids, selected])].filter((id) => !!archive.nodes[id]);
  for (const id of neighbors(archive, selected, classes).filter((id) => !unique.includes(id)).slice(0, 20)) {
    if (unique.length >= limit) break;
    unique.push(id);
  }
  return unique.slice(0, limit);
}
export function layout(archive: Archive, ids: number[], classes: boolean) {
  const visible = new Set(ids.slice(0, limit).filter((id) => !!archive.nodes[id] && (classes || !archive.nodes[id].type.startsWith("Class /"))));
  const edges: { from: number; to: number; labels: string[]; cycle: boolean }[] = [];
  const seen = new Map<string, number>();
  let omitted = 0;
  for (const id of visible) for (const field of archive.nodes[id].fields) {
    if (field.target === undefined || !visible.has(field.target)) continue;
    const key = `${id}:${field.target}`;
    const previous = seen.get(key);
    if (previous !== undefined) { if (edges[previous].labels.length < 10) edges[previous].labels.push(field.name); edges[previous].cycle ||= !!field.cycle; continue; }
    if (edges.length >= edgeLimit) { omitted++; continue; }
    seen.set(key, edges.length);
    edges.push({ from: id, to: field.target, labels: [field.name], cycle: !!field.cycle });
  }
  const graph = new dagre.graphlib.Graph();
  graph.setGraph({ rankdir: "LR", ranksep: 100, nodesep: 28, marginx: 28, marginy: 28 });
  graph.setDefaultEdgeLabel(() => ({}));
  for (const id of visible) graph.setNode(String(id), { width: 190, height: 62 });
  for (const edge of edges) graph.setEdge(String(edge.from), String(edge.to), { width: 80, height: 16 });
  dagre.layout(graph);
  return { width: graph.graph().width ?? 1, height: graph.graph().height ?? 1, omitted,
    nodes: [...visible].map((id) => ({ id, ...graph.node(String(id)) })),
    edges: edges.map((edge) => {
      const shape = graph.edge(String(edge.from), String(edge.to));
      const middle = shape.points[Math.floor(shape.points.length / 2)] ?? { x: 0, y: 0 };
      return { ...edge, ...shape, x: middle.x, y: middle.y - 6 };
    }),
  };
}
