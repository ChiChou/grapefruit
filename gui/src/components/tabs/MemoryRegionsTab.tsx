import { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { RefreshCw, Search, X, Binary } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { LoadingRows } from "@/components/shared/Loading";
import { AddressBands } from "@/components/shared/AddressBands";
import { RegionMap } from "@/components/shared/RegionMap";
import { Status, useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { usePlatformQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import { bytes, color, layout } from "@/lib/regions";

export function MemoryRegionsTab() {
  const { status, pid } = useSession();
  const { openFilePanel } = useDock();
  const query = usePlatformQuery(["memory", "regions"], (api) => api.memory.regions(), { retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false });
  const [filter, setFilter] = useState("");
  const [protection, setProtection] = useState("all");
  const [unowned, setUnowned] = useState(false);
  const [selected, setSelected] = useState<string>();
  const host = useRef<HTMLDivElement>(null);
  const filtered = useMemo(() => {
    const text = filter.trim().toLowerCase();
    return (query.data?.items ?? []).filter((region) => (protection === "all" || protection === "executable" && region.protection.includes("x") || region.protection === protection) && (!unowned || !region.module) && `${region.base} ${region.module ?? ""} ${region.file?.path ?? "Anonymous"}`.toLowerCase().includes(text));
  }, [query.data, filter, protection, unowned]);
  const code = usePlatformQuery(["code-region", selected ?? ""], async (api) => {
    const [region, hooks] = await Promise.all([api.memory.codeInfo(selected!), api.native.locations()]);
    return { ...region, hooks: hooks.items.filter((h) => h.address && BigInt(h.address) >= BigInt(region.base) && BigInt(h.address) < BigInt(region.base) + BigInt(region.size)), hooksPartial: hooks.partial };
  }, { enabled: false, retry: false });
  const map = useMemo(() => layout(filtered), [filtered]);
  const rows = useVirtualizer({ count: map.items.length, getScrollElement: () => host.current, estimateSize: () => 36, overscan: 10 });
  const keys = useList(host, { count: map.items.length, scroll: (index) => rows.scrollToIndex(index) });
  const active = map.items.find((item) => item.region.base === selected)?.region;
  const select = (base: string) => {
    setSelected(base);
    const index = map.items.findIndex((item) => item.region.base === base);
    if (index >= 0) rows.scrollToIndex(index, { align: "auto" });
  };
  const columns = "grid grid-cols-[10rem_3rem_5.5rem_minmax(10rem,1fr)] items-center gap-3";
  return <div className="flex h-full min-h-0 flex-col">
    <div role="toolbar" aria-label="Memory map controls" className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-2 py-1">
      <Button variant="ghost" size="sm" disabled={status !== Status.Ready || query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} />{query.data ? "Refresh" : "Load regions"}</Button>
      <div className="relative min-w-36 max-w-md flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input aria-label="Filter memory regions" placeholder="Address, module or path" className="h-7 pl-7 text-xs" value={filter} onChange={(event) => setFilter(event.target.value)} /></div>
      <select aria-label="Memory protection" value={protection} onChange={(event) => setProtection(event.target.value)} className="h-7 rounded border bg-background px-2 text-xs"><option value="all">All permissions</option><option value="executable">Executable code</option>{["---", "r--", "rw-", "r-x", "rwx", "--x", "-w-", "-wx"].map((perm) => <option key={perm}>{perm}</option>)}</select>
      <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={unowned} onChange={(e) => setUnowned(e.target.checked)} />Outside known images</label>
      <Button size="xs" variant="ghost" disabled={!/^0x[0-9a-f]+$/i.test(filter) || !query.data} onClick={() => { const address = BigInt(filter); const found = query.data?.items.find((r) => BigInt(r.base) <= address && BigInt(r.base) + BigInt(r.size) > address); if (found) { setFilter(""); setProtection("all"); setUnowned(false); select(found.base); } }}>Locate address</Button>
      {query.data && <span className="text-xs text-muted-foreground">{filtered.length.toLocaleString()} / {query.data.items.length.toLocaleString()}, {bytes(map.total)}</span>}
    </div>
    {query.error && <p role="alert" className="border-b p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.truncated && <p role="status" className="border-b px-3 py-2 text-xs text-amber-600 dark:text-amber-400">Showing the first {query.data.items.length.toLocaleString()} of {query.data.total.toLocaleString()} regions.</p>}
    {map.total > 0n && <RegionMap items={map.items} total={map.total} selected={selected} select={select} />}
    <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto" aria-label="Memory regions">
      {!query.data ? query.isFetching ? <LoadingRows /> : <p className="p-4 text-xs text-muted-foreground">Load region metadata to inspect the address space.</p> : !map.items.length ? <p role="status" className="p-4 text-xs text-muted-foreground">No matching regions</p> : <div className="min-w-[36rem]">
        <div className={`${columns} sticky top-0 z-10 h-8 border-b bg-background px-3 text-[11px] text-muted-foreground`}><span>Address</span><span>Access</span><span className="text-right">Size</span><span>Module / Backing file</span></div>
        <div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => {
          const { region } = map.items[row.index];
          return <button type="button" key={region.base} data-nav-index={row.index} aria-label={`Region ${region.base}`} aria-pressed={selected === region.base} onClick={() => setSelected(region.base)} title={region.file?.path ?? region.module ?? "Anonymous"} className={`${columns} absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 aria-pressed:bg-accent`} style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
            <span className="truncate font-mono">{region.base}</span><span className="font-mono" style={{ color: color(region.protection) }}>{region.protection}</span><span className="text-right tabular-nums text-muted-foreground">{bytes(region.size)}</span><span className="truncate">{region.module ?? region.file?.path ?? "Anonymous"}</span>
          </button>;
        })}</div>
      </div>}
    </div>
    {active && <section aria-label="Selected memory region" className="max-h-[45%] shrink-0 overflow-auto border-t bg-muted/15 px-3 py-2 text-xs">
      <div className="flex flex-wrap items-center gap-2"><span className="font-mono">{active.base}–0x{(BigInt(active.base) + BigInt(active.size)).toString(16)}</span><span className="font-mono text-muted-foreground">{active.protection}</span><span>{bytes(active.size)}</span>
        <Button size="xs" variant="ghost" disabled={!active.protection.includes("r") || status !== Status.Ready} onClick={() => openFilePanel({ id: `memory_${active.base}`, component: "memory", title: active.base, params: { address: active.base, size: Math.min(active.size, 2048), workspacePid: pid } })}><Binary />Read bytes</Button>
        {active.protection.includes("x") && <Button size="xs" variant="secondary" disabled={code.isFetching || status !== Status.Ready} onClick={() => void code.refetch()}>Inspect code</Button>}
        <Button size="icon-xs" variant="ghost" aria-label="Clear region selection" className="ml-auto" onClick={() => setSelected(undefined)}><X /></Button>
      </div>
      {code.error && <p role="alert" className="py-2 text-destructive">{code.error.message}</p>}
      {code.isFetching && <p role="status" className="py-2 text-muted-foreground">Loading section and hook metadata…</p>}
      {code.data && <div className="mt-2 space-y-2 border-t pt-2" aria-label="Code region details"><div className="flex flex-wrap items-center gap-2"><span>{code.data.module?.name ?? "Outside known images"}</span><time className="text-muted-foreground">{new Date(code.data.capturedAt).toLocaleTimeString()}</time>{code.data.module && <Button size="xs" variant="ghost" onClick={() => openFilePanel({ id: `binaryLayout:${code.data!.module!.path}`, component: "binaryLayout", title: `${code.data!.module!.name}: Layout`, params: { path: code.data!.module!.path, workspacePid: pid } })}>Binary layout</Button>}<span className="text-muted-foreground">{code.data.hooks.length} active native export hooks</span></div>
        {code.data.sections.length > 0 && <div className="h-48"><AddressBands items={code.data.sections.map((s, i) => ({ id: String(i), name: s.name, start: s.address, size: s.size, protection: code.data!.protection }))} select={(id) => { const section = code.data!.sections[Number(id)]; openFilePanel({ id: `disassembly_${section.address}`, component: "disassembly", title: section.name, params: { address: section.address, name: section.name, workspacePid: pid } }); }} points={code.data.hooks.filter((h) => h.address).map((h) => ({ name: h.name, address: h.address! }))} /></div>}
        {!code.data.sections.length && <p className="text-muted-foreground">No section metadata for this mapping.</p>}
        {code.data.hooks.map((hook, i) => <button key={i} className="mr-3 font-mono hover:text-primary" onClick={() => openFilePanel({ id: `disassembly_${hook.address}`, component: "disassembly", title: hook.name, params: { address: hook.address, name: hook.name, workspacePid: pid } })}>{hook.name} ({hook.address})</button>)}
        {(code.data.partial || code.data.hooksPartial) && <p role="status">Metadata limits reached; this view is partial.</p>}
      </div>}
      {active.file && <p className="mt-1 break-all font-mono text-muted-foreground">{active.file.path}, offset 0x{active.file.offset.toString(16)}</p>}
    </section>}
    {query.data && <footer className="flex min-h-7 shrink-0 flex-wrap items-center gap-x-3 border-t px-3 text-[11px] text-muted-foreground"><time dateTime={new Date(query.data.capturedAt).toISOString()} title={new Date(query.data.capturedAt).toISOString()}>Enumerated {new Date(query.data.capturedAt).toLocaleTimeString()}</time><span>Region metadata, {query.data.capturedAt - query.data.startedAt} ms</span>{status !== Status.Ready && <span>Target unavailable</span>}</footer>}
  </div>;
}
