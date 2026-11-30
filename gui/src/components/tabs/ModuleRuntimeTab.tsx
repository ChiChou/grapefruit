import { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Package } from "lucide-react";

import { RuntimeExplorerBar } from "@/components/shared/RuntimeBrowserBar";
import { ReflectionResults } from "@/components/shared/ReflectionBrowser";
import { Skeleton } from "@/components/ui/skeleton";
import { useDock } from "@/context/DockContext";
import { useFruityQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import type { ViewProps } from "@/lib/workspace";

import type { ClassSummary, ProtocolSummary } from "@agent/fruity/modules/classdump";
import type { SwiftKind, SwiftType } from "@agent/fruity/modules/swift";

interface Params {
  path: string;
}

type Filter = "all" | SwiftKind;
type Row = {
  id: string;
  name: string;
  module?: string;
  kind: SwiftKind | "objc";
  swift?: SwiftType;
  objc?: ClassSummary;
  protocol?: ProtocolSummary;
};

const labels: Record<Filter, string> = {
  all: "All types",
  class: "Classes",
  struct: "Structs",
  enum: "Enums",
  protocol: "Protocols",
};

export function ModuleRuntimeTab({ params }: ViewProps<Params>) {
  const { openFilePanel } = useDock();
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const scroll = useRef<HTMLDivElement>(null);
  const swift = useFruityQuery(["swift", "types", params.path], (api) => api.swift.types(params.path));
  const objc = useFruityQuery(["classes", "module", params.path], (api) => api.classdump.entriesForModule(params.path));
  const protocols = useFruityQuery(["protocols", "module", params.path], (api) => api.classdump.protocolsForModule(params.path));

  const rows = useMemo(() => {
    const matched = new Set((swift.data ?? []).flatMap((item) => item.objcClass ? [item.objcClass] : []));
    const matchedProtocols = new Set((swift.data ?? []).flatMap((item) => item.objcProtocol ? [item.objcProtocol] : []));
    const values: Row[] = (swift.data ?? []).map((item) => ({
      id: `swift:${item.id}`,
      name: item.name,
      module: item.module,
      kind: item.kind,
      swift: item,
      objc: item.objcClass ? (objc.data ?? []).find((value) => value.name === item.objcClass) : undefined,
      protocol: item.objcProtocol ? (protocols.data ?? []).find((value) => value.name === item.objcProtocol) : undefined,
    }));
    for (const item of objc.data ?? []) {
      if (matched.has(item.name)) continue;
      values.push({ id: `objc:${item.name}`, name: item.displayName, kind: "objc", objc: item });
    }
    for (const item of protocols.data ?? []) {
      if (matchedProtocols.has(item.name)) continue;
      values.push({ id: `protocol:${item.name}`, name: item.displayName, kind: "protocol", protocol: item });
    }
    return values.sort((a, b) => a.name.localeCompare(b.name));
  }, [objc.data, protocols.data, swift.data]);

  const visible = useMemo(() => {
    const query = search.trim().toLowerCase();
    return rows.filter((item) =>
      (filter === "all" || (filter === "class" ? item.kind === "class" || item.kind === "objc" : item.kind === filter)) &&
      (!query || `${item.module ?? ""}.${item.name} ${item.objc?.name ?? ""} ${item.protocol?.name ?? ""}`.toLowerCase().includes(query))
    );
  }, [filter, rows, search]);
  const virtual = useVirtualizer({ count: visible.length, getScrollElement: () => scroll.current, estimateSize: () => 40 });
  const keys = useList(scroll, { count: visible.length, scroll: (index) => virtual.scrollToIndex(index) });
  const pending = swift.isPending || objc.isPending || protocols.isPending;
  const error = swift.error ?? objc.error ?? protocols.error;

  const openSwift = (item: SwiftType) => openFilePanel({ id: `swift:${item.id}`, component: "swiftRuntime", title: item.name, params: { typeId: item.id } });
  const openObjC = (item: ClassSummary) => openFilePanel({ id: `class_${item.name}`, component: "classDetail", title: item.displayName, params: { className: item.name } });
  const openProtocol = (item: ProtocolSummary) => openFilePanel({ id: `protocol_${item.name}`, component: "protocolDetail", title: item.displayName, params: { name: item.name } });
  const moduleName = params.path.slice(params.path.lastIndexOf("/") + 1);

  return <div className="flex h-full min-h-0 flex-col overflow-hidden">
    <ReflectionResults>
    <RuntimeExplorerBar modules={<div title={params.path} className="flex h-7 max-w-28 shrink-0 items-center gap-1.5 rounded-md border px-2 text-xs"><Package className="size-3.5 shrink-0 text-muted-foreground" /><span className="truncate">{moduleName}</span></div>} filter={filter} filters={(Object.keys(labels) as Filter[]).map((value) => ({ value, label: labels[value] }))} onFilterChange={setFilter} search={search} onSearchChange={setSearch} placeholder="Filter runtime types" />
    <div ref={scroll} {...keys} className="min-h-0 flex-1 overflow-auto">
      {pending ? <div className="space-y-2 p-3">{Array.from({ length: 18 }).map((_, index) => <Skeleton key={index} className="h-5" style={{ width: `${45 + index * 17 % 50}%` }} />)}</div>
        : error ? <p role="alert" className="p-3 text-xs text-destructive">{error.message}</p>
        : !visible.length ? <div className="flex h-full items-center justify-center text-xs text-muted-foreground">No runtime types</div>
        : <div className="relative" style={{ height: virtual.getTotalSize() }}>{virtual.getVirtualItems().map((row) => {
          const item = visible[row.index];
          return <div key={row.key} className="absolute left-0 right-0 flex items-center gap-2 border-b border-border/50 px-3 hover:bg-muted/50" style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
            <button data-nav-index={row.index} type="button" className="min-w-0 flex-1 truncate text-left font-mono text-xs" onClick={() => item.swift ? openSwift(item.swift) : item.objc ? openObjC(item.objc) : item.protocol && openProtocol(item.protocol)}>{item.name}</button>
            <span className="text-[10px] capitalize text-muted-foreground">{item.kind === "objc" ? "class" : item.kind}</span>
            {item.swift && <button type="button" className="rounded border px-1.5 py-0.5 text-[9px] text-muted-foreground hover:text-foreground" onClick={() => openSwift(item.swift!)}>Swift</button>}
            {item.objc && <button type="button" className="rounded border px-1.5 py-0.5 text-[9px] text-muted-foreground hover:text-foreground" onClick={() => openObjC(item.objc!)}>ObjC</button>}
            {item.protocol && <button type="button" className="rounded border px-1.5 py-0.5 text-[9px] text-muted-foreground hover:text-foreground" onClick={() => openProtocol(item.protocol!)}>ObjC</button>}
          </div>;
        })}</div>}
    </div>
    {!pending && !error && <div className="shrink-0 border-t px-3 py-2 text-[11px] tabular-nums text-muted-foreground">{visible.length.toLocaleString()} of {rows.length.toLocaleString()} runtime types</div>}
    </ReflectionResults>
  </div>;
}
