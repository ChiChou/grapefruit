import { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Search, ArrowUpRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger } from "@/components/ui/select";
import { PanelActions } from "@/components/shared/PanelActions";
import { Skeleton } from "@/components/ui/skeleton";
import { useDock } from "@/context/DockContext";
import { useSession } from "@/context/SessionContext";
import { useFruityQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";

export function RuntimeClassesPanel({ runtime }: { runtime: "objc" | "swift" }) {
  const { mode } = useSession();
  const { openFilePanel } = useDock();
  const [search, setSearch] = useState("");
  const [scope, setScope] = useState(mode === "daemon" ? "__main__" : "__app__");
  const scroll = useRef<HTMLDivElement>(null);
  const objc = useFruityQuery(["classes", scope], (api) => api.classdump.entries(scope), { enabled: runtime === "objc" });
  const swift = useFruityQuery(["swift", "list", scope], (api) => api.swift.list(scope), { enabled: runtime === "swift" });
  const query = runtime === "objc" ? objc : swift;
  const classes = useMemo(() => runtime === "objc"
    ? (objc.data ?? []).map((item) => ({ id: item.name, name: item.displayName, qualified: item.name }))
    : (swift.data ?? []).filter((item) => item.kind === "class").map((item) => ({ id: item.id, name: item.name, qualified: `${item.module}.${item.name}` })), [objc.data, runtime, swift.data]);
  const rows = useMemo(() => {
    const terms = search.toLowerCase().trim().split(/\s+/).filter(Boolean);
    return classes.filter((item) => terms.every((term) => `${item.name} ${item.qualified}`.toLowerCase().includes(term))).sort((a, b) => a.name.localeCompare(b.name));
  }, [classes, search]);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroll.current, estimateSize: () => 32, overscan: 8 });
  const keys = useList(scroll, { count: rows.length, scroll: (index) => virtual.scrollToIndex(index) });
  const open = (item: typeof rows[number], separate = false) => openFilePanel(runtime === "objc"
    ? { id: `class_${item.id}`, component: "classDetail", title: item.name, params: { className: item.id, separate } }
    : { id: `swift:${item.id}`, component: "swiftRuntime", title: item.name, params: { typeId: item.id, separate } });
  const explorer = () => openFilePanel({
    id: runtime === "objc" ? "objc-runtime" : "swift-browser",
    component: runtime === "objc" ? "objcRuntime" : "swiftBrowser",
    title: runtime === "objc" ? "Objective-C" : "Swift",
    params: { filter: "all", search, scope, request: crypto.randomUUID() },
  });

  return <div className="flex h-full min-h-0 flex-col">
    <PanelActions>
      <Select value={scope} onValueChange={(value) => { if (value) { setScope(value); if (scroll.current) scroll.current.scrollTop = 0; } }}>
        <SelectTrigger size="sm" aria-label="Class scope" className="data-[size=sm]:h-7 w-20 rounded-sm border-0 px-2 py-0 text-xs text-muted-foreground shadow-none hover:bg-muted/50 hover:text-foreground dark:bg-transparent dark:hover:bg-muted/50">{scope === "__main__" ? "Main" : scope === "__app__" ? "App" : "All"}</SelectTrigger>
        <SelectContent align="end">
          <SelectItem value="__main__">Main</SelectItem>
          <SelectItem value="__app__">App</SelectItem>
          <SelectItem value="__global__">All</SelectItem>
        </SelectContent>
      </Select>
    </PanelActions>
    <div className="flex h-10 shrink-0 items-center gap-2 border-b px-2">
      <div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label="Search classes" placeholder="Search classes" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-7 text-xs" /></div>
    </div>
    <div ref={scroll} {...keys} className="min-h-0 flex-1 overflow-auto">
      {query.isPending ? <div className="space-y-3 p-3">{Array.from({ length: 16 }, (_, index) => <Skeleton key={index} className="h-5" />)}</div>
        : query.error ? <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>
        : !rows.length ? <p className="p-3 text-xs text-muted-foreground">No classes found</p>
        : <div className="relative" style={{ height: virtual.getTotalSize() }}>{virtual.getVirtualItems().map((row) => {
          const item = rows[row.index];
          return <div key={item.id} className="group absolute left-0 right-0 flex items-center hover:bg-muted/50 focus-within:bg-muted/50" style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
            <button type="button" data-nav-index={row.index} title={item.qualified} className="h-full min-w-0 flex-1 truncate px-3 text-left font-mono text-xs" onFocus={() => open(item)} onClick={() => open(item)}>{item.name}</button>
            <Button size="icon-xs" variant="ghost" className="mr-1 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" aria-label={`Open ${item.name} in new tab`} title="Open in new tab" onClick={() => open(item, true)}><ArrowUpRight /></Button>
          </div>;
        })}</div>}
    </div>
    <div className="flex h-9 shrink-0 items-stretch border-t text-xs text-muted-foreground">
      {runtime === "objc" && <button type="button" className="flex-1 hover:bg-muted/50 hover:text-foreground" onClick={() => openFilePanel({ id: "classHierarchy", component: "classHierarchy", title: "Class tree", params: {} })}>Class tree</button>}
      <button type="button" className="flex-1 hover:bg-muted/50 hover:text-foreground" onClick={explorer}>Full explorer</button>
    </div>
  </div>;
}
