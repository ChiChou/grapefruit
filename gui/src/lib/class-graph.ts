import type { ClassNode } from '@agent/common/hierarchy';
import type { Archive, Node } from './keyed-archive.ts';

export function graph(items: ClassNode[], contracts: boolean): Archive {
  const visible = items.filter((item) => contracts || item.kind === 'class');
  const ids = new Map(visible.map((item, index) => [item.id, index]));
  const nodes: Node[] = visible.map((item, id) => ({ id, type: item.name, summary: item.owner || item.kind, incoming: [], fields: [
    ...(item.parent && ids.has(item.parent) ? [{ name: 'Extends', value: '', target: ids.get(item.parent)! }] : []),
    ...(contracts ? item.contracts.filter((ref) => ids.has(ref)).map((ref) => ({ name: 'Adopts', value: '', target: ids.get(ref)! })) : []),
  ] }));
  let edges = 0;
  for (const node of nodes) for (const field of node.fields) { nodes[field.target!].incoming.push(node.id); edges++; }
  return { nodes, edges, roots: [], cycles: 0, issues: [] };
}
