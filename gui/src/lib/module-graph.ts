import type { LinkCapture } from '@agent/common/symbol';
import type { Archive, Node } from './keyed-archive.ts';
export interface Image { key: string; name: string; path?: string; imports: LinkCapture['imports']; declarations: string[] }
export function graph(captures: LinkCapture[], mode: 'all' | 'declared' | 'resolved') {
  const images: Image[] = [], ids = new Map<string, number>(), nodes: Node[] = [];
  const add = (key: string, path?: string) => {
    const found = ids.get(key); if (found !== undefined) return found;
    const id = images.length; ids.set(key, id);
    images.push({ key, name: (path ?? key).split('/').at(-1)!, path, imports: [], declarations: [] });
    nodes.push({ id, type: images[id].name, summary: path ? 'Loaded image' : 'Not resolved to a loaded image', fields: [], incoming: [] });
    return id;
  };
  for (const capture of captures) {
    const root = add(capture.path, capture.path);
    if (mode !== 'resolved') for (const dep of capture.dependencies) {
      const id = add(dep.path ?? `Declared: ${dep.name}`, dep.path);
      images[id].declarations.push(`${dep.type}: ${dep.name}`);
      nodes[root].fields.push({ name: `Declared (${dep.type})`, value: '', target: id });
    }
    if (mode !== 'declared') {
      const groups = new Map<number, number>();
      for (const imp of capture.imports) {
        const id = add(imp.provider ?? `Unresolved: ${imp.declared ?? 'unknown'}`, imp.provider);
        images[id].imports.push(imp); groups.set(id, (groups.get(id) ?? 0) + 1);
      }
      for (const [id, count] of groups) nodes[root].fields.push({ name: `${images[id].path ? 'Resolved' : 'Unresolved'} imports (${count})`, value: '', target: id });
    }
  }
  let edges = 0;
  for (const node of nodes) for (const field of node.fields) { nodes[field.target!].incoming.push(node.id); edges++; }
  return { images, archive: { nodes, edges, cycles: 0, issues: [], roots: [] } satisfies Archive };
}
