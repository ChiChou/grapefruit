import { useCallback, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Download, List, RefreshCw, ScanSearch } from "lucide-react";
import { Button } from "@/components/ui/button";
import { LoadingRows } from "@/components/shared/Loading";
import { RegionMap } from "@/components/shared/RegionMap";
import { MemoryRangeInspector } from "@/components/shared/MemoryRangeInspector";
import { MemorySearch } from "@/components/shared/MemorySearch";
import { Status, useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import { bytes, color, layout } from "@/lib/regions";

export function MemoryRegionsTab() {
  const { status, pid, device } = useSession();
  const query = usePlatformQuery(["memory", "regions"], (api) => api.memory.regions(), { retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false });
  const [access, setAccess] = useState<string[]>([]);
  const [exactAccess, setExactAccess] = useState("");
  const [unowned, setUnowned] = useState(false);
  const [selected, setSelected] = useState<string>();
  const [view, setView] = useState<"ranges" | "scan">("ranges");
  const [matches, setMatches] = useState<string[]>([]);
  const host = useRef<HTMLDivElement>(null);
  const filtered = useMemo(() => {
    return (query.data?.items ?? []).filter((region) => (!exactAccess ? access.every((permission) => region.protection.includes(permission)) : region.protection === exactAccess) && (!unowned || !region.module));
  }, [query.data, access, exactAccess, unowned]);
  const map = useMemo(() => layout(filtered.filter((region) => region.protection !== "---")), [filtered]);
  const rows = useVirtualizer({ count: filtered.length, getScrollElement: () => host.current, estimateSize: () => 36, overscan: 10 });
  const keys = useList(host, { count: filtered.length, scroll: (index) => rows.scrollToIndex(index) });
  const active = filtered.find((item) => item.base === selected);
  const protections = useMemo(() => {
    const readable = ["r--", "rw-", "r-x", "rwx"];
    return exactAccess ? readable.filter((item) => item === exactAccess) : readable.filter((item) => access.every((permission) => item.includes(permission)));
  }, [access, exactAccess]);
  const select = (base: string) => {
    setSelected(base);
    const index = filtered.findIndex((item) => item.base === base);
    if (index >= 0) rows.scrollToIndex(index, { align: "auto" });
  };
  const snapshot = (base: string, size: number) => `/api/memory/${encodeURIComponent(String(device))}/${pid}?address=${encodeURIComponent(base)}&size=${size}`;
  const resetMatches = useCallback(() => setMatches([]), []);
  const addMatch = useCallback((address: string) => setMatches((items) => items.length >= 10000 ? items : [...items, address]), []);
  const selectMatch = useCallback((address: string) => {
    const point = BigInt(address);
    const region = filtered.find((item) => point >= BigInt(item.base) && point < BigInt(item.base) + BigInt(item.size));
    if (region) setSelected(region.base);
  }, [filtered]);
  const permission = (value: string, checked: boolean) => {
    const current = exactAccess ? [..."rwx"].filter((item) => exactAccess.includes(item)) : access;
    setExactAccess("");
    setAccess(checked ? [...new Set([...current, value])] : current.filter((item) => item !== value));
  };
  const columns = "grid grid-cols-[10rem_3rem_5.5rem_minmax(10rem,1fr)] items-center gap-3";
  return <div className="flex h-full min-h-0 flex-col">
    <div role="toolbar" aria-label="Memory map controls" className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-2 py-1">
      <Button variant="ghost" size="sm" disabled={status !== Status.Ready || query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} />{query.data ? "Refresh" : "Load regions"}</Button>
      <div role="group" aria-label="Required memory permissions" className="flex h-7 items-center gap-2 rounded border px-2">{["r", "w", "x"].map((item) => <label key={item} className="flex items-center gap-1 text-xs font-mono uppercase"><input type="checkbox" checked={(exactAccess || access.join("")).includes(item)} onChange={(event) => permission(item, event.target.checked)} />{item}</label>)}</div>
      <div role="group" aria-label="Common memory protections" className="flex items-center gap-0.5"><Button size="xs" variant={!exactAccess && !access.length ? "secondary" : "ghost"} aria-pressed={!exactAccess && !access.length} onClick={() => { setExactAccess(""); setAccess([]); }}>Any</Button>{["r--", "rw-", "r-x", "rwx"].map((item) => <Button key={item} size="xs" variant={exactAccess === item ? "secondary" : "ghost"} aria-pressed={exactAccess === item} className="font-mono" onClick={() => { setExactAccess(item); setAccess([]); }}>{item}</Button>)}</div>
      <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={unowned} onChange={(e) => setUnowned(e.target.checked)} />Outside known images</label>
      <div role="group" aria-label="Memory tool" className="flex items-center rounded border p-0.5"><Button size="xs" variant={view === "ranges" ? "secondary" : "ghost"} aria-pressed={view === "ranges"} onClick={() => setView("ranges")}><List />Ranges</Button><Button size="xs" variant={view === "scan" ? "secondary" : "ghost"} aria-pressed={view === "scan"} onClick={() => setView("scan")}><ScanSearch />Scan</Button></div>
      {query.data && <span className="text-xs text-muted-foreground">{filtered.length.toLocaleString()} / {query.data.items.length.toLocaleString()}, {bytes(map.total)} accessible</span>}
    </div>
    {query.error && <p role="alert" className="border-b p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.truncated && <p role="status" className="border-b px-3 py-2 text-xs text-amber-600 dark:text-amber-400">Showing the first {query.data.items.length.toLocaleString()} of {query.data.total.toLocaleString()} regions.</p>}
    {map.total > 0n && <RegionMap items={map.items} total={map.total} selected={selected} select={select} points={matches} />}
    <div className="flex min-h-0 flex-1">
    {view === "scan" ? <div className="min-w-0 flex-1"><MemorySearch protections={protections} unowned={unowned} match={addMatch} reset={resetMatches} select={selectMatch} /></div> : <div ref={host} {...keys} className="min-h-0 min-w-0 flex-1 overflow-auto" aria-label="Memory regions">
      {!query.data ? query.isFetching ? <LoadingRows /> : <p className="p-4 text-xs text-muted-foreground">Load region metadata to inspect the address space.</p> : !filtered.length ? <p role="status" className="p-4 text-xs text-muted-foreground">No matching regions</p> : <div className="min-w-[36rem]">
        <div className={`${columns} sticky top-0 z-10 h-8 border-b bg-background px-3 text-[11px] text-muted-foreground`}><span>Address</span><span>Access</span><span className="text-right">Size</span><span>Module / Backing file</span></div>
        <div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => {
          const region = filtered[row.index];
          return <div key={region.base} className="group absolute inset-x-0 border-b border-border/30" style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
            <button type="button" data-nav-index={row.index} aria-label={`Inspect region ${region.base}`} aria-pressed={selected === region.base} onClick={() => setSelected(region.base)} title={region.file?.path ?? region.module ?? "Anonymous"} className={`${columns} h-full w-full px-3 pr-11 text-left text-xs hover:bg-muted/40 aria-pressed:bg-accent`}>
              <span className="truncate font-mono">{region.base}</span><span className="flex items-center gap-1 font-mono"><i aria-hidden="true" className="size-2 shrink-0 rounded-sm" style={{ backgroundColor: color(region.protection) }} />{region.protection}</span><span className="text-right tabular-nums text-muted-foreground">{bytes(region.size)}</span><span className="truncate">{region.module ?? region.file?.path ?? "Anonymous"}</span>
            </button>
            {region.protection.includes("r") && <Button nativeButton={false} render={<a href={snapshot(region.base, region.size)} download />} variant="ghost" size="icon-xs" className="absolute right-2 top-1 opacity-0 transition-opacity group-hover:opacity-100" aria-label={`Dump ${region.base}`} title="Dump range"><Download /></Button>}
          </div>;
        })}</div>
      </div>}
    </div>}
    {active && <MemoryRangeInspector region={active} dump={snapshot(active.base, active.size)} close={() => setSelected(undefined)} />}
    </div>
  </div>;
}
