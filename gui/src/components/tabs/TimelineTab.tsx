import { useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ExternalLink, RefreshCw, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { LoadingRows } from "@/components/shared/Loading";
import { TimelineChart } from "@/components/shared/TimelineChart";
import { useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { useList } from "@/lib/use-list";
import { events, extent, intersects } from "@/lib/timeline";

type History = { rows: Record<string, unknown>[]; total: number; error?: string };

export function TimelineTab() {
  const { device, identifier, platform } = useSession();
  const { openFilePanel } = useDock();
  const source = platform === "droid" ? "http" : "nsurl";
  const query = useQuery({
    queryKey: ["timeline", device, identifier, source],
    queryFn: async ({ signal }) => {
      const history = async (path: string, key: string): Promise<History> => {
        try {
          const response = await fetch(`/api/${path}/${encodeURIComponent(device!)}/${encodeURIComponent(identifier!)}?limit=2000`, { signal });
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          const data = await response.json();
          if (!Array.isArray(data[key])) throw new Error("Invalid history response");
          return { rows: data[key].slice(0, 2000), total: data.total ?? data[key].length };
        } catch (error) { if (signal.aborted) throw error; return { rows: [], total: 0, error: String(error) }; }
      };
      const [requests, hooks] = await Promise.all([history(`history/${source}`, "requests"), history("hooks", "hooks")]);
      return { requests, hooks, loadedAt: Date.now() };
    },
    enabled: !!device && !!identifier, staleTime: Infinity, gcTime: 0, retry: false,
  });
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState("all");
  const [offset, setOffset] = useState("0");
  const [range, setRange] = useState<[number, number]>();
  const [selected, setSelected] = useState<string>();
  const parsedOffset = Number(offset);
  const offsetValid = offset.trim() !== "" && Number.isFinite(parsedOffset) && Math.abs(parsedOffset) <= 86400000;
  const normalized = useMemo(() => events(query.data?.requests.rows ?? [], query.data?.hooks.rows ?? [], offsetValid ? parsedOffset : 0), [query.data, parsedOffset, offsetValid]);
  const matched = useMemo(() => normalized.items.filter((item) => (kind === "all" || kind === item.kind) && `${item.title} ${item.detail.category ?? ""}`.toLowerCase().includes(search.toLowerCase())), [normalized, kind, search]);
  const bounds = extent(matched);
  const filtered = useMemo(() => range ? matched.filter((item) => intersects(item, ...range)) : matched, [matched, range]);
  const current = normalized.items.find((item) => item.id === selected);
  const host = useRef<HTMLDivElement>(null);
  const rows = useVirtualizer({ count: filtered.length, getScrollElement: () => host.current, estimateSize: () => 32, overscan: 10 });
  const keys = useList(host, { count: filtered.length, scroll: (index) => rows.scrollToIndex(index) });
  const [start, end] = range ?? bounds;
  const select = (id: string) => { setSelected(id); const index = filtered.findIndex((item) => item.id === id); if (index >= 0) rows.scrollToIndex(index, { align: "auto" }); };
  const columns = "grid grid-cols-[5.5rem_4rem_minmax(8rem,1fr)_minmax(8rem,35%)] items-center gap-3";
  return <div className="flex h-full min-h-0 flex-col">
    <div role="toolbar" aria-label="Timeline controls" className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-2 py-1">
      <Button variant="ghost" size="icon-xs" aria-label="Refresh timeline" disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} /></Button>
      <Input className="h-7 min-w-36 max-w-md flex-1 text-xs" aria-label="Filter timeline" placeholder="URL, symbol or category" value={search} onChange={(event) => { setSearch(event.target.value); setRange(undefined); }} />
      <select aria-label="Timeline source" value={kind} onChange={(event) => { setKind(event.target.value); setRange(undefined); }} className="h-7 rounded border bg-background px-2 text-xs"><option value="all">All events</option><option value="request">Requests</option><option value="hook">Hooks</option></select>
      <span className="text-xs text-muted-foreground">{filtered.length.toLocaleString()} events</span>
    </div>
    {(query.data?.requests.error || query.data?.hooks.error) && <div role="alert" className="border-b p-2 text-xs text-destructive">{query.data.requests.error && <p>Requests: {query.data.requests.error}</p>}{query.data.hooks.error && <p>Hooks: {query.data.hooks.error}</p>}</div>}
    {matched.length > 0 && <TimelineChart items={matched} range={range} onRange={setRange} select={select} />}
    {matched.length > 0 && <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1 text-[11px] text-muted-foreground">
      <label className="flex items-center gap-1">From<Input type="number" aria-label="Timeline start (ms)" className="h-7 w-24 text-xs" value={Math.round(start - bounds[0])} onChange={(event) => { const value = Number(event.target.value) + bounds[0]; if (event.target.value && value >= bounds[0] && value < end) setRange([value, end]); }} /></label>
      <label className="flex items-center gap-1">To<Input type="number" aria-label="Timeline end (ms)" className="h-7 w-24 text-xs" value={Math.round(end - bounds[0])} onChange={(event) => { const value = Number(event.target.value) + bounds[0]; if (event.target.value && value > start && value <= bounds[1]) setRange([start, value]); }} /></label><span>ms</span>
      <Button variant="ghost" size="xs" disabled={!range} onClick={() => setRange(undefined)}>Reset interval</Button>
      <label className="ml-auto flex items-center gap-1" title="Added to device request timestamps to align them with server-received hook timestamps">Request clock offset<Input type="number" aria-label="Request clock offset (ms)" aria-invalid={!offsetValid} className="h-7 w-24 text-xs" value={offset} onChange={(event) => { setOffset(event.target.value); setRange(undefined); }} /><span>ms</span></label>
    </div>}
    <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto">
      {query.isLoading ? <LoadingRows /> : !filtered.length ? <p role="status" className="p-4 text-xs text-muted-foreground">{normalized.items.length ? "No events in this interval" : "No recorded events. Enable captures from Hooks, then refresh."}</p> : <div className="min-w-[34rem]">
        <div className={`${columns} sticky top-0 z-10 h-8 border-b bg-background px-3 text-[11px] text-muted-foreground`}><span>Offset</span><span>Source</span><span>Event</span><span>Duration / Position</span></div>
        <div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => { const item = filtered[row.index]; const left = Math.max(0, Math.min(100, (item.start - start) / (end - start) * 100)); const right = Math.max(left, Math.min(100, (item.end - start) / (end - start) * 100)); return <button type="button" key={item.id} data-nav-index={row.index} aria-label={item.title} aria-pressed={selected === item.id} onClick={() => setSelected(item.id)} title={item.title} className={`${columns} absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 aria-pressed:bg-accent`} style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
          <span className="truncate font-mono text-muted-foreground">{((item.start - bounds[0]) / 1000).toFixed(3)} s</span><span className="text-[11px] text-muted-foreground">{item.kind === "hook" ? "Hook" : "HTTP"}</span><span className="truncate font-mono">{item.title}</span><span className="relative block h-5"><span className={`absolute top-1 h-3 min-w-0.5 rounded-sm ${item.kind === "hook" ? "bg-purple-400/60" : item.failed ? "bg-red-400/60" : "bg-blue-400/60"}`} style={{ left: `${left}%`, width: `${right - left}%` }} /><span className="relative px-1 text-[10px]">{item.kind === "request" ? item.incomplete ? "Incomplete" : `${item.end - item.start} ms` : "Event"}</span></span>
        </button>; })}</div>
      </div>}
    </div>
    {current && <section aria-label="Selected timeline event" className="max-h-[35%] shrink-0 overflow-auto border-t bg-muted/15 px-3 py-2 text-xs">
      <div className="flex items-start gap-2"><span className="min-w-0 break-all font-mono">{current.title}</span>{current.kind === "request" && <Button size="xs" variant="ghost" onClick={() => openFilePanel({ id: `traffic_${source}_${current.detail.id}`, component: source === "http" ? "droidHttp" : "nsurl", title: "Request", params: { requestId: String(current.detail.id) } })}><ExternalLink />Open request</Button>}<Button variant="ghost" size="icon-xs" aria-label="Clear timeline selection" className="ml-auto shrink-0" onClick={() => setSelected(undefined)}><X /></Button></div>
      <p className="mt-1 text-[11px] text-muted-foreground">{new Date(current.start).toISOString()} / {current.kind === "hook" ? "Server received" : "Device time + offset"}</p>
      {current.kind === "hook" && <pre className="mt-2 whitespace-pre-wrap break-all text-[11px]">{String(current.detail.line ?? "")}{current.detail.extra ? `\n${JSON.stringify(current.detail.extra, null, 2)}` : ""}{current.detail.backtrace ? `\n${JSON.stringify(current.detail.backtrace, null, 2)}` : ""}</pre>}
    </section>}
    {query.data && <footer className="flex min-h-7 shrink-0 flex-wrap gap-x-3 border-t px-3 text-[11px] text-muted-foreground"><span>Requests: device clock / Hooks: server receipt / clocks may differ</span><span>{query.data.requests.rows.length}/{query.data.requests.total} requests / {query.data.hooks.rows.length}/{query.data.hooks.total} hooks loaded</span>{normalized.invalid > 0 && <span>{normalized.invalid} invalid timestamps omitted</span>}</footer>}
  </div>;
}
