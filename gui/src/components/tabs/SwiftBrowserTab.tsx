import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";

import { RuntimeExplorerBar } from "@/components/shared/RuntimeBrowserBar";
import { RuntimeModules, useRuntimeModules } from "@/components/shared/RuntimeModules";
import { ReflectionResults, useReflection } from "@/components/shared/ReflectionBrowser";
import { Skeleton } from "@/components/ui/skeleton";
import { useDock } from "@/context/DockContext";
import { useFruityQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import type { ViewProps } from "@/lib/workspace";

import type { SwiftKind, SwiftType } from "@agent/fruity/modules/swift";

type Filter = "all" | SwiftKind;
type Row = { type: "header"; label: string } | { type: "item"; value: SwiftType };
interface Params { filter?: Filter; search?: string; scope?: string; request?: string }

const filters: { value: Filter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "class", label: "Classes" },
  { value: "struct", label: "Structs" },
  { value: "enum", label: "Enums" },
  { value: "protocol", label: "Protocols" },
];

export function SwiftBrowserTab({ params }: ViewProps<Params>) {
  const selected = useReflection();
  const { openFilePanel } = useDock();
  const modules = useRuntimeModules(params.scope, params.request);
  const scope = JSON.stringify(modules.paths);
  const [search, setSearch] = useState(params.search ?? "");
  const [filter, setFilter] = useState<Filter>(params.filter ?? "all");
  const scroll = useRef<HTMLDivElement>(null);
  const types = useFruityQuery(["swift", "list", scope], (api) => api.swift.list(modules.paths), { enabled: !modules.pending && !modules.error });
  useEffect(() => { if (params.filter) setFilter(params.filter); if (params.search !== undefined) setSearch(params.search); }, [params.filter, params.search, params.request]);

  const visible = useMemo(() => {
    const terms = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return (types.data ?? []).filter((item) => (filter === "all" || item.kind === filter) && terms.every((term) => `${item.kind} ${item.module}.${item.name}`.toLowerCase().includes(term))).sort((a, b) => a.name.localeCompare(b.name));
  }, [filter, search, types.data]);
  const rows = useMemo(() => {
    if (filter !== "all") return visible.map((value): Row => ({ type: "item", value }));
    const result: Row[] = [];
    for (const kind of ["class", "struct", "enum", "protocol"] as SwiftKind[]) {
      const values = visible.filter((item) => item.kind === kind);
      if (!values.length) continue;
      result.push({ type: "header", label: `${filters.find((item) => item.value === kind)?.label} · ${values.length.toLocaleString()}` });
      result.push(...values.map((value): Row => ({ type: "item", value })));
    }
    return result;
  }, [filter, visible]);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroll.current, estimateSize: (index) => rows[index]?.type === "header" ? 28 : 32 });
  const keys = useList(scroll, { count: rows.length, scroll: (index) => virtual.scrollToIndex(index) });

  const pending = modules.pending || (!modules.error && types.isPending);
  const error = modules.error ?? types.error;

  return <div className="flex h-full min-h-0 flex-col overflow-hidden">
    <ReflectionResults>
    <RuntimeExplorerBar modules={<RuntimeModules selection={modules} />} filter={filter} filters={filters} onFilterChange={setFilter} search={search} onSearchChange={setSearch} placeholder="Search runtime" />
    <div ref={scroll} {...keys} className="min-h-0 flex-1 overflow-auto">
      {pending ? <div className="space-y-2 p-3">{Array.from({ length: 18 }).map((_, index) => <Skeleton key={index} className="h-5" style={{ width: `${45 + index * 13 % 50}%` }} />)}</div>
        : error ? <p role="alert" className="p-3 text-xs text-destructive">{error.message}</p>
        : !rows.length ? <div className="flex h-full items-center justify-center text-xs text-muted-foreground">No Swift types</div>
        : <div className="relative" style={{ height: virtual.getTotalSize() }}>{virtual.getVirtualItems().map((row) => {
          const value = rows[row.index];
          if (value.type === "header") return <div key={row.key} className="absolute left-0 right-0 flex items-center border-b bg-muted/30 px-3 text-[10px] font-medium uppercase tracking-wide text-muted-foreground" style={{ height: row.size, transform: `translateY(${row.start}px)` }}>{value.label}</div>;
          const item = value.value;
          return <button key={row.key} aria-pressed={selected === `swift:${item.id}`} data-nav-index={row.index} type="button" className="absolute left-0 right-0 flex items-center gap-3 border-b border-border/50 px-3 text-left hover:bg-muted/50 aria-pressed:bg-accent" style={{ height: row.size, transform: `translateY(${row.start}px)` }} onClick={() => openFilePanel({ id: `swift:${item.id}`, component: "swiftRuntime", title: item.name, params: { typeId: item.id } })}>
            <span className="min-w-0 flex-1 truncate font-mono text-xs" title={`${item.module}.${item.name}`}>{item.name}</span>
            {(item.objcClass || item.objcProtocol) && <span className="text-[10px] text-muted-foreground">ObjC</span>}
          </button>;
        })}</div>}
    </div>
    {!pending && !error && <div className="h-8 shrink-0 border-t px-3 leading-8 text-[11px] tabular-nums text-muted-foreground">{visible.length.toLocaleString()} of {(types.data?.length ?? 0).toLocaleString()} Swift types</div>}
    </ReflectionResults>
  </div>;
}
