export interface Node {
  id: string;
  name: string;
  full: string;
  children?: Node[];
}
export interface Row {
  node: Node;
  depth: number;
  parent?: string;
  expanded?: boolean;
  position: number;
  siblings: number;
}
interface Branch { full: string; name: string; packages: Map<string, Branch>; classes: Node[] }

export function tree(names: string[]): Node[] {
  const root: Branch = { full: "", name: "", packages: new Map(), classes: [] };
  for (const full of new Set(names)) {
    const parts = full.startsWith("[") ? [full] : full.split(".");
    const name = parts.pop()!;
    let branch = root;
    for (const part of parts) {
      let child = branch.packages.get(part);
      if (!child) {
        child = { full: branch.full ? `${branch.full}.${part}` : part, name: part, packages: new Map(), classes: [] };
        branch.packages.set(part, child);
      }
      branch = child;
    }
    branch.classes.push({ id: `class:${full}`, name, full });
  }
  const sorted = (nodes: Node[]) => nodes.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const visit = (branch: Branch): Node[] => [
    ...sorted([...branch.packages.values()].map((child) => {
      let name = child.name;
      while (!child.classes.length && child.packages.size === 1) {
        child = child.packages.values().next().value!;
        name += `.${child.name}`;
      }
      return { id: `package:${child.full}`, name, full: child.full, children: visit(child) };
    })),
    ...sorted(branch.classes),
  ];
  return visit(root);
}

export function filter(nodes: Node[], query: string): Node[] {
  const term = query.trim().toLowerCase();
  if (!term) return nodes;
  return nodes.flatMap((node) => {
    if (!node.children) return node.full.toLowerCase().includes(term) ? [node] : [];
    const children = filter(node.children, term);
    return children.length ? [{ ...node, children }] : [];
  });
}

export function rows(nodes: Node[], expanded: Set<string>, filtering = false, collapsed = new Set<string>()): Row[] {
  const result: Row[] = [];
  const visit = (nodes: Node[], depth: number, parent?: string) => {
    nodes.forEach((node, index) => {
      const open = node.children ? filtering ? !collapsed.has(node.id) : expanded.has(node.id) : undefined;
      result.push({ node, depth, parent, expanded: open, position: index + 1, siblings: nodes.length });
      if (open) visit(node.children!, depth + 1, node.id);
    });
  };
  visit(nodes, 1);
  return result;
}
