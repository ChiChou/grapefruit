import { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { RefreshCw, Map } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { LoadingRows } from "@/components/shared/Loading";
import { useFruityQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { useSession } from "@/context/SessionContext";
import { useList } from "@/lib/use-list";

export function DyldCachePanel() {
  const { pid } = useSession(), { openFilePanel } = useDock();
  const [filter, setFilter] = useState(""), [scope, setScope] = useState("all"), [selected, select] = useState("");
  const query = useFruityQuery(["dyld-cache"], (api) => api.dyld.capture(), { retry: false });
  const images = useMemo(() => (query.data?.images ?? []).filter((image) => image.path.toLowerCase().includes(filter.toLowerCase()) && (scope === "all" || (scope === "loaded") === image.loaded)), [query.data, filter, scope]);
  const host = useRef<HTMLDivElement>(null);
  const rows = useVirtualizer({ count: images.length, getScrollElement: () => host.current, estimateSize: () => 48, overscan: 6 });
  const keys = useList(host, { count: images.length, scroll: (i) => rows.scrollToIndex(i) });
  const open = (path?: string) => {
    select(path ?? "");
    openFilePanel({ id: path ? `dyldCache:${path}` : "dyldCache", component: "dyldCache", title: path ? `${path.split("/").at(-1)}: Cache` : "dyld shared cache", params: { path, workspacePid: pid } });
  };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 items-center gap-2 border-b px-2 py-1.5">
      <Input data-search aria-label="Filter cached images" placeholder="Framework or library" value={filter} onChange={(e) => setFilter(e.target.value)} className="h-7 min-w-0 text-xs" />
      <Button size="icon-xs" variant="ghost" aria-label="Refresh shared cache" title="Refresh shared cache" disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} /></Button>
    </div>
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-2 py-1.5">
      <select aria-label="Cache image scope" className="h-7 min-w-0 flex-1 rounded border bg-background text-xs" value={scope} onChange={(e) => setScope(e.target.value)}><option value="all">All cached images</option><option value="loaded">Loaded in this process</option><option value="unloaded">Not loaded</option></select>
      <Button size="xs" variant="ghost" onClick={() => open()}><Map />Mappings</Button>
    </div>
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.partial && <p role="status" className="border-b px-3 py-1 text-xs text-muted-foreground">Partial metadata capture</p>}
    {query.data?.issues.map((issue, i) => <p key={i} role="alert" className="px-3 py-1 text-xs text-destructive">{issue}</p>)}
    <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto" aria-label="Cached images">
      {query.isPending ? <LoadingRows /> : !images.length ? <p className="p-3 text-xs text-muted-foreground">No matching images</p> : <div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => { const image = images[row.index]; return <button key={image.path} data-nav-index={row.index} aria-label={`Cached image ${image.path}`} aria-pressed={selected === image.path} title={image.path} className="absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 aria-pressed:bg-accent" style={{ top: row.start, height: row.size }} onClick={() => open(image.path)}><div className="truncate">{image.path.split("/").at(-1)}</div><div className="truncate font-mono text-muted-foreground">{image.loaded ? image.address : "Not loaded"}</div></button>; })}</div>}
    </div>
    {query.data && <footer className="flex min-h-7 shrink-0 items-center justify-between gap-2 border-t px-2 text-[11px] text-muted-foreground"><span>{images.length} / {query.data.total} images</span><time dateTime={new Date(query.data.capturedAt).toISOString()}>{new Date(query.data.capturedAt).toLocaleTimeString()}</time></footer>}
  </div>;
}
