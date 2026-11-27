export interface Tree { names: string[]; parents: number[] }

export function index(tree: Tree) {
  const first = new Int32Array(tree.names.length + 1).fill(-1);
  const next = new Int32Array(tree.names.length).fill(-1);
  for (let id = tree.names.length - 1; id >= 0; id--) {
    const parent = tree.parents[id];
    const slot = parent >= 0 && parent < tree.names.length && parent !== id ? parent : tree.names.length;
    next[id] = first[slot];
    first[slot] = id;
  }
  return { first, next };
}

export function rows(tree: Tree, links: ReturnType<typeof index>, expanded: Set<number>, keyword: string) {
  const query = keyword.trim().toLowerCase();
  const included = new Uint8Array(tree.names.length);
  let matches = 0;
  if (query) tree.names.forEach((name, id) => {
    if (!name.toLowerCase().includes(query)) return;
    matches++;
    while (id >= 0 && id < included.length && !included[id]) {
      included[id] = 1;
      id = tree.parents[id];
    }
  });
  const result: { id: number; depth: number }[] = [];
  const stack: { id: number; depth: number }[] = [];
  const seen = new Uint8Array(tree.names.length);
  if (links.first[tree.names.length] !== -1) stack.push({ id: links.first[tree.names.length], depth: 0 });
  while (stack.length) {
    const row = stack.pop()!;
    if (seen[row.id]) continue;
    seen[row.id] = 1;
    const sibling = links.next[row.id];
    if (sibling !== -1) stack.push({ id: sibling, depth: row.depth });
    if (query && !included[row.id]) continue;
    result.push(row);
    const child = links.first[row.id];
    if (child !== -1 && (query || expanded.has(row.id))) stack.push({ id: child, depth: row.depth + 1 });
  }
  return { rows: result, matches };
}
