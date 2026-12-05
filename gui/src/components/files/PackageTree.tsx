import { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ChevronDown, ChevronRight, Folder, Shapes } from "lucide-react";
import { useTranslation } from "react-i18next";
import { tree, filter, rows as flatten, type Node } from "@/lib/java-tree";
import { useList } from "@/lib/use-list";
import { descriptorToName } from "@/lib/dex";
import type { Item } from "@/lib/analysis/types";

export function PackageTree({ items, search, selected, onSelect }: { items: Item[]; search: string; selected?: string; onSelect(item: Item): void }) {
  const { t } = useTranslation();
  const root = useRef<HTMLDivElement>(null);
  const [expanded, setExpanded] = useState(new Set<string>());
  const [collapsed, setCollapsed] = useState(new Set<string>());
  const members = useMemo(() => new Map<string, Item>(items.flatMap((item) => (item.members ?? []).map((member) => [`method:${member.id}`, member] as const))), [items]);
  const nodes = useMemo(() => {
    const classes = new Map(items.map((item) => [item.name, item]));
    const visit = (nodes: Node[]): Node[] => nodes.map((node) => {
      if (node.children) return { ...node, children: visit(node.children) };
      const cls = classes.get(node.full)!;
      return { ...node, children: [
        ...(cls.classInfo?.fields ?? []).map((field, index) => ({ id: `field:${cls.id}:${index}`, name: `${field.name}: ${descriptorToName(field.type)}`, full: `${cls.name}.${field.name}` })),
        ...(cls.members ?? []).map((member) => ({ id: `method:${member.id}`, name: member.name.slice(cls.name.length + 1), full: `${member.name} ${member.detail ?? ""}` })),
      ] };
    });
    return visit(tree(items.map((item) => item.name)));
  }, [items]);
  const matches = useMemo(() => filter(nodes, search), [nodes, search]);
  const rows = useMemo(() => flatten(matches, expanded, !!search.trim(), collapsed), [matches, expanded, search, collapsed]);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => root.current, estimateSize: () => 28, getItemKey: (index) => rows[index].node.id, overscan: 10 });
  const keys = useList(root, { count: rows.length, scroll: (index) => virtual.scrollToIndex(index) });
  return <div ref={root} {...keys} role="tree" aria-label="DEX packages" className="min-h-0 flex-1 overflow-auto">
    {!rows.length && <p role="status" className="p-3 text-xs text-muted-foreground">{t("no_results")}</p>}
    <div role="presentation" style={{ height: virtual.getTotalSize(), position: "relative" }}>{virtual.getVirtualItems().map((entry) => {
      const row = rows[entry.index], branch = !!row.node.children, item = members.get(row.node.id);
      const category = row.node.id.startsWith("field:") ? "Field" : item ? (item.flags ?? 0) & 8 ? "Static method" : "Instance method" : row.node.id.startsWith("class:") ? "Class" : "Package";
      const Chevron = row.expanded ? ChevronDown : ChevronRight;
      return <button key={entry.key} type="button" role="treeitem" data-nav-index={entry.index} aria-label={row.node.full} title={`${category}: ${row.node.full}`}
        aria-level={row.depth} aria-expanded={row.expanded} aria-selected={!branch && item?.id === selected} aria-posinset={row.position} aria-setsize={row.siblings}
        className={`absolute inset-x-0 flex items-center gap-1.5 pr-2 text-left text-xs outline-none hover:bg-accent/50 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring ${!branch && item?.id === selected ? "bg-accent text-accent-foreground" : ""}`}
        style={{ top: entry.start, height: entry.size, paddingLeft: 8 + (row.depth - 1) * 14 }}
        onFocus={() => { if (!branch && item?.address !== undefined) onSelect(item); }}
        onClick={() => {
          if (!branch) { if (item?.address !== undefined) onSelect(item); return; }
          const update = search.trim() ? setCollapsed : setExpanded;
          update((old) => { const next = new Set(old); if (next.has(row.node.id)) next.delete(row.node.id); else next.add(row.node.id); return next; });
        }}>
        {branch ? <Chevron className="size-3 shrink-0 text-muted-foreground" /> : <span className="w-3 shrink-0" />}
        {branch ? category === "Class" ? <Shapes className="size-3.5 shrink-0 text-muted-foreground" /> : <Folder className="size-3.5 shrink-0 text-muted-foreground" /> : <span aria-label={category} className={`mx-1 size-2 shrink-0 rounded-full ${category === "Field" ? "bg-amber-500" : category === "Static method" ? "bg-violet-500" : "bg-sky-500"}`} />}
        <span className="truncate font-mono">{row.node.name}</span>
      </button>;
    })}</div>
  </div>;
}
