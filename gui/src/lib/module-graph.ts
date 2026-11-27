import type { LinkCapture } from '@agent/common/symbol';
import type { Archive } from './keyed-archive';
import { children, type Image, type Mode } from './module-tree.ts';

export function graph(path: string, captures: Map<string, LinkCapture>, mode: Mode) {
  const items: Image[] = [{ key: path, path, name: captures.get(path)?.name ?? path.split('/').at(-1)!, imports: [], declarations: [] }];
  const ids = new Map([[path, 0]]);
  const archive: Archive = { nodes: [], roots: [], issues: [], edges: 0, cycles: 0 };
  let omitted = 0;
  for (let index = 0; index < items.length; index++) {
    const item = items[index], capture = item.path ? captures.get(item.path) : undefined;
    const node = { id: index, type: item.name, summary: capture ? 'Dependencies loaded' : item.path ? 'Not inspected' : 'Unresolved module', fields: [] as Archive['nodes'][number]['fields'], incoming: [] as number[] };
    archive.nodes.push(node);
    if (!capture) continue;
    for (const child of children(capture, mode)) {
      let target = ids.get(child.key);
      if (target === undefined) {
        if (items.length >= 400) { omitted++; continue; }
        target = items.length;
        ids.set(child.key, target);
        items.push(child);
      }
      if (archive.edges >= 1000) { omitted++; continue; }
      node.fields.push({ name: child.declarations.length ? 'declared' : 'imports', value: child.key, target });
      archive.edges++;
    }
  }
  for (const node of archive.nodes) for (const edge of node.fields) {
    archive.nodes[edge.target!].incoming.push(node.id);
  }
  const visiting = new Set<number>(), visited = new Set<number>();
  const visit = (id: number) => {
    if (visited.has(id)) return;
    visiting.add(id);
    for (const edge of archive.nodes[id].fields) {
      if (visiting.has(edge.target!)) { edge.cycle = true; archive.cycles++; }
      else visit(edge.target!);
    }
    visiting.delete(id); visited.add(id);
  };
  visit(0);
  return { archive, items, omitted };
}
