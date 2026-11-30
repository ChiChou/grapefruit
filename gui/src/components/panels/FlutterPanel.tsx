import { LoadingRows } from "@/components/shared/Loading";
import { PanelActions } from "@/components/shared/PanelActions";
import { useState } from "react";
import { Activity, Search } from "lucide-react";
import { usePlatformQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Issues, SnapshotActions } from "@/components/shared/RuntimeInspector";
import { RuntimeList } from "@/components/shared/RuntimeList";

export function FlutterPanel() {
  const { openFilePanel } = useDock();
  const [tab, setTab] = useState("engines");
  const [search, setSearch] = useState("");
  const query = usePlatformQuery(["flutterInspect"], (api) => api.flutter.inspect());
  const traffic = (channel = "") => openFilePanel({ id: `flutter-traffic:${channel || "*"}`, component: "flutterChannels", title: channel ? `Traffic / ${channel}` : "Flutter Traffic", params: { channel } });
  const term = search.toLowerCase();
  const engines = (query.data?.engines ?? []).filter((engine) => `${engine.id} ${engine.className} ${engine.isolate}`.toLowerCase().includes(term));
  const channels = (query.data?.channels ?? []).filter((channel) => `${channel.name} ${channel.type} ${channel.codec}`.toLowerCase().includes(term));
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex min-h-9 shrink-0 items-center gap-1 border-b pr-1">
      <Tabs value={tab} onValueChange={(value) => setTab(String(value))} className="min-w-0 flex-1"><TabsList variant="line" className="h-9 w-full"><TabsTrigger value="engines" className="flex-1">Engines / {query.data?.engines.length ?? 0}</TabsTrigger><TabsTrigger value="channels" className="flex-1">Channels / {query.data?.channels.length ?? 0}</TabsTrigger></TabsList></Tabs>
    </div>
    <PanelActions><SnapshotActions inline name="flutter" value={query.data} busy={query.isFetching} refresh={() => query.refetch()}><Button variant="ghost" size="icon-xs" title="Flutter Traffic" aria-label="Flutter Traffic" onClick={() => traffic()}><Activity /></Button></SnapshotActions></PanelActions>
    <div className="flex shrink-0 items-center gap-1 border-b px-2 py-1"><div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search className="h-7 pl-7 text-xs" aria-label="Search Flutter" placeholder={tab === "engines" ? "Search engines" : "Search channels"} value={search} onChange={(event) => setSearch(event.target.value)} /></div></div>
    <Issues error={query.error} issues={query.data?.issues} />
    {query.isPending ? <LoadingRows /> : tab === "engines" ? <RuntimeList label="Flutter engines" items={engines} row={(engine, index) => <button type="button" data-nav-index={index} aria-label={`${engine.className} ${engine.id}`} className="min-w-0 flex-1 text-left" title={engine.className} onClick={() => openFilePanel({ id: `flutter-engine:${engine.id}`, component: "flutterEngine", title: `Flutter / ${engine.id}`, params: { engine: engine.id } })}>
      <span className="flex items-center gap-2 text-xs"><span className={`size-1.5 shrink-0 rounded-full ${engine.running ? "bg-emerald-500" : "bg-muted-foreground"}`} /><span className="truncate font-mono">{engine.id}</span><span className="ml-auto text-[10px] text-muted-foreground">{engine.plugins.length} plugins</span></span>
      <span className="mt-1 block truncate text-[11px] text-muted-foreground">{engine.isolate ?? engine.className}</span>
    </button>} /> : <RuntimeList label="Flutter channels" items={channels} row={(channel, index) => <>
      <button type="button" data-nav-index={index} aria-label={channel.name} className="min-w-0 flex-1 text-left" title={`${channel.name}\n${channel.codec ?? ""}\n${channel.messenger ?? ""}`} onClick={() => traffic(channel.name)}>
        <span className="block truncate font-mono text-xs">{channel.name}</span><span className="mt-1 block truncate text-[11px] text-muted-foreground">{channel.type} / {channel.codec ?? "—"}</span>
      </button>
      <Button variant="ghost" size="icon-xs" title={`Traffic / ${channel.name}`} aria-label={`Traffic / ${channel.name}`} onClick={() => traffic(channel.name)}><Activity className="size-3.5" /></Button>
    </>} />}
  </div>;
}
