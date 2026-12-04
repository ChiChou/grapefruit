import { useMemo } from "react";
import { ChevronRight, ChevronDown, Folder, FolderOpen, File } from "lucide-react";
import { Tree, useBranch } from "../shared/Tree";
import type { Item } from "@/lib/analysis/types";
import { formatSize } from "@/lib/explorer";

interface Node { id: string; name: string; item?: Item; children?: Map<string, Node> }

function Branch({ node, level, selected, search, onSelect }: { node: Node; level: number; selected?: string; search: string; onSelect(item: Item): void }) {
  const [open, setOpen] = useBranch(!!search, search);
  const directory = !!node.children;
  const Icon = directory ? open ? FolderOpen : Folder : File;
  return <>
    <button type="button" role="treeitem" data-tree-toggle={directory ? "" : undefined} aria-level={level} aria-expanded={directory ? open : undefined} aria-selected={!directory && selected === node.item?.id} aria-label={node.name} title={node.item?.name ?? node.name} onClick={() => directory ? setOpen(!open) : node.item && onSelect(node.item)} style={{ paddingLeft: 8 + (level - 1) * 16 }} className="flex h-8 w-full items-center gap-2 pr-3 text-left text-xs hover:bg-accent/50 aria-selected:bg-accent focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring">
      {directory ? open ? <ChevronDown className="size-3 shrink-0" /> : <ChevronRight className="size-3 shrink-0" /> : <span className="w-3 shrink-0" />}
      <Icon className="size-3.5 shrink-0 text-muted-foreground" /><span className="min-w-0 flex-1 truncate">{node.name}</span>
      {!directory && node.item?.size !== undefined && <span className="shrink-0 text-[10px] text-muted-foreground">{formatSize(node.item.size)}</span>}
    </button>
    {directory && open && <div role="group">{sorted(node.children!).map((child) => <Branch key={child.id} node={child} level={level + 1} selected={selected} search={search} onSelect={onSelect} />)}</div>}
  </>;
}
const sorted = (nodes: Map<string, Node>) => [...nodes.values()].sort((a, b) => Number(!!b.children) - Number(!!a.children) || a.name.localeCompare(b.name));

export function ArchiveTree({ items, selected, search, onSelect }: { items: Item[]; selected?: string; search: string; onSelect(item: Item): void }) {
  const roots = useMemo(() => {
    const roots = new Map<string, Node>();
    for (const item of items) {
      const parts = item.name.split("/").filter(Boolean);
      if (!parts.length) continue;
      if (parts.length > 64) parts.splice(63, parts.length - 63, parts.slice(63).join("/"));
      let children = roots;
      let path = "";
      for (let i = 0; i < parts.length; i++) {
        const name = parts[i];
        path += `${name}/`;
        const directory = i < parts.length - 1 || item.directory;
        const key = directory ? `dir:${path}` : `file:${item.id}`;
        if (!children.has(key)) children.set(key, { id: key, name, ...(directory ? { children: new Map() } : { item }) });
        if (directory) children = children.get(key)!.children!;
      }
    }
    return sorted(roots);
  }, [items]);
  return <div className="min-h-0 flex-1 overflow-auto"><Tree label="Archive entries">{roots.map((node) => <Branch key={node.id} node={node} level={1} selected={selected} search={search} onSelect={onSelect} />)}</Tree>{!roots.length && <p role="status" className="p-3 text-xs text-muted-foreground">No entries</p>}</div>;
}
