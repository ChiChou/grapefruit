import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";

import { RuntimeExplorerBar } from "@/components/shared/RuntimeBrowserBar";
import { RuntimeModules, useRuntimeModules } from "@/components/shared/RuntimeModules";
import { ReflectionResults, useReflection } from "@/components/shared/ReflectionBrowser";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { useDock } from "@/context/DockContext";
import { useFruityQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import type { ViewProps } from "@/lib/workspace";

import type { ClassSummary, ProtocolSummary } from "@agent/fruity/modules/classdump";

type Filter = "all" | "class" | "protocol";
type Item = { type: "class"; value: ClassSummary } | { type: "protocol"; value: ProtocolSummary };
type Row = Item | { type: "header"; label: string };
interface Params { filter?: Filter; search?: string; scope?: string; request?: string }

const filters: { value: Filter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "class", label: "Classes" },
  { value: "protocol", label: "Protocols" },
];

export function ObjCRuntimeTab({ params }: ViewProps<Params>) {
  const selected = useReflection();
  const { openFilePanel } = useDock();
  const modules = useRuntimeModules(params.scope, params.request);
  const scope = JSON.stringify(modules.paths);
  const [filter, setFilter] = useState<Filter>(params.filter ?? "all");
  const [search, setSearch] = useState(params.search ?? "");
  const scroll = useRef<HTMLDivElement>(null);
  const classes = useFruityQuery(["classes", scope], (api) => api.classdump.entries(modules.paths), { enabled: !modules.pending && !modules.error });
  const protocols = useFruityQuery(["protocols", scope], (api) => api.classdump.protocols(modules.paths), { enabled: !modules.pending && !modules.error });
  useEffect(() => { if (params.filter) setFilter(params.filter); if (params.search !== undefined) setSearch(params.search); }, [params.filter, params.search, params.request]);

  const items = useMemo(() => {
    const terms = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const matches = (item: ClassSummary | ProtocolSummary, kind: string) => terms.every((term) => `${kind} ${item.displayName} ${item.name}`.toLowerCase().includes(term));
    const classRows: Item[] = (classes.data ?? []).filter((item) => matches(item, "class")).sort((a, b) => a.displayName.localeCompare(b.displayName)).map((value) => ({ type: "class", value }));
    const protocolRows: Item[] = (protocols.data ?? []).filter((item) => matches(item, "protocol")).sort((a, b) => a.displayName.localeCompare(b.displayName)).map((value) => ({ type: "protocol", value }));
    if (filter === "class") return classRows;
    if (filter === "protocol") return protocolRows;
    const rows: Row[] = [];
    if (classRows.length) rows.push({ type: "header", label: `Classes · ${classRows.length.toLocaleString()}` }, ...classRows);
    if (protocolRows.length) rows.push({ type: "header", label: `Protocols · ${protocolRows.length.toLocaleString()}` }, ...protocolRows);
    return rows;
  }, [classes.data, filter, protocols.data, search]);
  const virtual = useVirtualizer({ count: items.length, getScrollElement: () => scroll.current, estimateSize: (index) => items[index]?.type === "header" ? 28 : 32 });
  const keys = useList(scroll, { count: items.length, scroll: (index) => virtual.scrollToIndex(index) });
  const pending = modules.pending || (!modules.error && (classes.isPending || protocols.isPending));
  const error = modules.error ?? classes.error ?? protocols.error;
  const total = (classes.data?.length ?? 0) + (protocols.data?.length ?? 0);
  const visible = items.filter((item) => item.type !== "header").length;
  const open = (item: Item) => item.type === "class"
    ? openFilePanel({ id: `class_${item.value.name}`, component: "classDetail", title: item.value.displayName, params: { className: item.value.name } })
    : openFilePanel({ id: `protocol_${item.value.name}`, component: "protocolDetail", title: item.value.displayName, params: { name: item.value.name } });

  return <div className="flex h-full min-h-0 flex-col overflow-hidden">
    <ReflectionResults>
    <RuntimeExplorerBar modules={<RuntimeModules selection={modules} />} filter={filter} filters={filters} onFilterChange={setFilter} search={search} onSearchChange={setSearch} placeholder="Search runtime" />
    <div ref={scroll} {...keys} className="min-h-0 flex-1 overflow-auto">
      {pending ? <div className="space-y-2 p-3">{Array.from({ length: 18 }).map((_, index) => <Skeleton key={index} className="h-5" style={{ width: `${40 + index * 17 % 50}%` }} />)}</div>
        : error ? <p role="alert" className="p-3 text-xs text-destructive">{error.message}</p>
        : !items.length ? <div className="flex h-full items-center justify-center text-xs text-muted-foreground">No runtime types</div>
        : <div className="relative" style={{ height: virtual.getTotalSize() }}>{virtual.getVirtualItems().map((row) => {
          const item = items[row.index];
          if (item.type === "header") return <div key={row.key} className="absolute left-0 right-0 flex items-center border-b bg-muted/30 px-3 text-[10px] font-medium uppercase tracking-wide text-muted-foreground" style={{ height: row.size, transform: `translateY(${row.start}px)` }}>{item.label}</div>;
          return <button key={row.key} aria-pressed={selected === `${item.type}_${item.value.name}`} data-nav-index={row.index} type="button" className="absolute left-0 right-0 flex items-center gap-3 border-b border-border/50 px-3 text-left hover:bg-muted/50 aria-pressed:bg-accent" style={{ height: row.size, transform: `translateY(${row.start}px)` }} onClick={() => open(item)}>
            <span className="min-w-0 flex-1 truncate font-mono text-xs" title={item.value.name}>{item.value.displayName}</span>
            {item.value.swift && <Badge variant="outline" className="h-5 px-1.5 text-[9px] font-normal">Swift</Badge>}
          </button>;
        })}</div>}
    </div>
    {!pending && !error && <div className="h-8 shrink-0 border-t px-3 leading-8 text-[11px] tabular-nums text-muted-foreground">{visible.toLocaleString()} of {total.toLocaleString()} runtime types<button type="button" className="float-right hover:text-foreground" onClick={() => openFilePanel({ id: "classHierarchy", component: "classHierarchy", title: "Class tree", params: {} })}>Class tree</button></div>}
    </ReflectionResults>
  </div>;
}
