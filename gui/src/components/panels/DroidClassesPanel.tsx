import { useList } from "@/lib/use-list";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Search, ListTree, ChevronRight, ChevronDown, Folder, Braces, ArrowUpRight } from "lucide-react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { PanelActions } from "@/components/shared/PanelActions";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { useDock } from "@/context/DockContext";
import { useDroidQuery } from "@/lib/queries";
import { tree, filter, rows as flatten, type Row } from "@/lib/java-tree";

const empty: string[] = [];
const preference = "java-classes-view";

export function DroidClassesPanel() {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const [search, setSearch] = useState("");
  const [view, setView] = useState(() => {
    try { return localStorage.getItem(preference) === "list" ? "list" : "tree"; } catch { return "tree"; }
  });
  const [expanded, setExpanded] = useState(new Set<string>());
  const [collapsed, setCollapsed] = useState(new Set<string>());
  const [selected, setSelected] = useState<string>();
  const scrollRef = useRef<HTMLDivElement>(null);
  const pending = useRef<number | null>(null);
  const { data: classes = empty, isLoading, error } = useDroidQuery(["classes"], (api) => api.classes.list() as Promise<string[]>);
  const nodes = useMemo(() => tree(classes), [classes]);
  const matches = useMemo(() => filter(nodes, search), [nodes, search]);
  const flat = useMemo<Row[]>(() => [...new Set(classes)].sort().map((full) => ({ node: { id: `class:${full}`, full, name: full }, depth: 1, position: 0, siblings: 0 } satisfies Row)), [classes]);
  const rows = useMemo(() => view === "tree"
    ? flatten(matches, expanded, !!search.trim(), collapsed)
    : flat.filter((row) => row.node.full.toLowerCase().includes(search.trim().toLowerCase())), [view, matches, expanded, collapsed, search, flat]);
  const virtualizer = useVirtualizer({ count: rows.length, getScrollElement: () => scrollRef.current, estimateSize: () => 28, getItemKey: (index) => rows[index].node.id, overscan: 8 });
  const keys = useList(scrollRef, { count: rows.length, scroll: (index) => virtualizer.scrollToIndex(index) });
  const focus = (index: number) => {
    pending.current = index;
    virtualizer.scrollToIndex(index);
    const item = scrollRef.current?.querySelector<HTMLElement>(`[data-nav-index="${index}"]`);
    if (item) { pending.current = null; item.focus(); }
  };
  useEffect(() => {
    if (pending.current === null) return;
    const item = scrollRef.current?.querySelector<HTMLElement>(`[data-nav-index="${pending.current}"]`);
    if (item) { pending.current = null; item.focus(); }
  });
  const toggle = (row: Row) => {
    const update = search.trim() ? setCollapsed : setExpanded;
    update((old) => { const next = new Set(old); if (next.has(row.node.id)) next.delete(row.node.id); else next.add(row.node.id); return next; });
  };
  const activate = (row: Row, separate = false) => {
    if (row.node.children) { toggle(row); return; }
    const className = row.node.full;
    setSelected(className);
    openFilePanel({ id: `javaclass_${className}`, component: "javaClassDetail", title: className, params: { className, separate } });
  };
  return <div className="flex h-full min-h-0 flex-col">
    <PanelActions><Button size="icon-xs" variant={view === "tree" ? "secondary" : "ghost"} aria-label="Package tree" title="Package tree" aria-pressed={view === "tree"} onClick={() => {
      const next = view === "tree" ? "list" : "tree";
      setView(next); pending.current = null; scrollRef.current?.scrollTo(0, 0);
      try { localStorage.setItem(preference, next); } catch { /* Storage is optional. */ }
    }}><ListTree className="size-3.5" /></Button></PanelActions>
    <div className="flex min-h-9 shrink-0 items-center border-b px-2 py-1">
      <div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label={t("search")} placeholder={t("search")} value={search} onChange={(event) => { setSearch(event.target.value); setCollapsed(new Set()); pending.current = null; scrollRef.current?.scrollTo(0, 0); }} className="h-7 pl-7 text-xs" /></div>
    </div>
    {error && <p role="alert" className="p-3 text-xs text-destructive">{error.message}</p>}
    <div ref={scrollRef} {...keys} role={view === "tree" ? "tree" : undefined} aria-label={view === "tree" ? "Java packages" : "Java class list"} className="min-h-0 flex-1 overflow-auto" onKeyDown={(event) => {
      if (view === "tree" && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.nativeEvent.isComposing) {
        const target = (event.target as HTMLElement).closest<HTMLElement>("[data-nav-index]");
        const index = Number(target?.dataset.navIndex), row = rows[index];
        if (row && event.key === "ArrowRight") {
          event.preventDefault();
          if (row.node.children) { if (!row.expanded) toggle(row); else focus(index + 1); }
          return;
        }
        if (row && event.key === "ArrowLeft") {
          event.preventDefault();
          if (row.expanded) toggle(row);
          else if (row.parent) focus(rows.findIndex((entry) => entry.node.id === row.parent));
          return;
        }
      }
      keys.onKeyDown(event);
    }}>
      {isLoading ? <div className="space-y-2 px-3 py-1.5">{Array.from({ length: 16 }, (_, i) => <Skeleton key={i} className="h-5" style={{ width: `${40 + (i * 17) % 50}%` }} />)}</div>
        : !rows.length ? <div role="status" className="flex h-full items-center justify-center text-sm text-muted-foreground">{t("no_results")}</div>
        : <div role="presentation" style={{ height: virtualizer.getTotalSize(), position: "relative" }}>{virtualizer.getVirtualItems().map((item) => {
          const row = rows[item.index], branch = !!row.node.children;
          const Chevron = row.expanded ? ChevronDown : ChevronRight;
          return <div key={item.key} className="group absolute inset-x-0" style={{ height: item.size, transform: `translateY(${item.start}px)` }}>
          <button type="button" data-nav-index={item.index} role={view === "tree" ? "treeitem" : undefined} aria-label={row.node.full} title={row.node.full}
            aria-level={view === "tree" ? row.depth : undefined} aria-expanded={row.expanded} aria-selected={view === "tree" ? selected === row.node.full : undefined}
            aria-posinset={view === "tree" ? row.position : undefined} aria-setsize={view === "tree" ? row.siblings : undefined}
            className={`flex h-full w-full items-center gap-1.5 pr-8 text-left text-xs outline-none hover:bg-accent/50 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring ${selected === row.node.full ? "bg-accent text-accent-foreground" : "text-foreground"}`}
            style={{ paddingLeft: 8 + (row.depth - 1) * 14 }} onFocus={() => { if (!branch) activate(row); }} onClick={() => activate(row)}>
            {view === "tree" && (branch ? <Chevron className="size-3 shrink-0 text-muted-foreground" /> : <span className="w-3 shrink-0" />)}
            {branch ? <Folder className="size-3.5 shrink-0 text-muted-foreground" /> : <Braces className="size-3.5 shrink-0 text-muted-foreground" />}
            <span className="truncate font-mono">{row.node.name}</span>
          </button>
          {!branch && <Button size="icon-xs" variant="ghost" className="absolute right-1 top-0.5 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" aria-label={`Open ${row.node.full} in new tab`} title="Open in new tab" onClick={() => activate(row, true)}><ArrowUpRight className="size-3.5" /></Button>}
          </div>;
        })}</div>}
    </div>
  </div>;
}
