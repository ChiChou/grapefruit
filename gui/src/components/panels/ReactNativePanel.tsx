import { LoadingRows } from "@/components/shared/Loading";
import { AnalyzeFile } from "@/components/shared/AnalyzeFile";
import { bundlePath } from "@/lib/runtime-source";
import { useEffect, useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Activity, Braces, Code, Download, FileSearch, Info, RefreshCw, Search, Trash2 } from "lucide-react";
import { PanelActions } from "@/components/shared/PanelActions";
import type { RNInstance } from "@agent/common/hermes";
import { useSession, Status } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { usePlatformQuery } from "@/lib/queries";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Issues } from "@/components/shared/RuntimeInspector";
import { RuntimeList } from "@/components/shared/RuntimeList";

interface Bundle { id: number; url: string; hash: string; size: number }
const filename = (url: string) => url.split("/").pop() || url;

export function ReactNativePanel() {
  const { openFilePanel } = useDock();
  const { device, identifier, socket, status } = useSession();
  const [tab, setTab] = useState("instances");
  const [handle, setHandle] = useState("");
  const [search, setSearch] = useState("");
  const instances = usePlatformQuery<RNInstance[]>(["rnList"], (api) => api.rn.list());
  const selected = instances.data?.find((instance) => instance.handle === handle) ?? instances.data?.[0];
  const details = usePlatformQuery(["rnInspect", selected?.handle ?? "", selected?.arch ?? ""], (api) => api.rn.inspect(selected!.handle, selected!.arch), { enabled: !!selected });
  const bundles = useQuery<{ logs: Bundle[]; total: number }>({
    queryKey: ["hermesHistory", device, identifier],
    queryFn: async () => { const response = await fetch(`/api/hermes/${device}/${identifier}?limit=1000`); if (!response.ok) throw new Error("Cannot load Hermes bundles"); return response.json(); },
    enabled: !!device && !!identifier,
  });
  const { refetch: refreshBundles } = bundles;
  useEffect(() => {
    if (!socket || status !== Status.Ready) return;
    const refresh = () => void refreshBundles();
    socket.on("hermes", refresh);
    return () => { socket.off("hermes", refresh); };
  }, [socket, status, refreshBundles]);
  const action = useMutation({ mutationFn: async ({ item, download = false }: { item?: Bundle; download?: boolean }) => {
    const url = `/api/hermes/${device}/${identifier}${item ? `/${download ? "download/" : ""}${item.id}` : ""}`;
    const response = await fetch(url, { method: download ? "GET" : "DELETE" });
    if (!response.ok) throw new Error("Bundle operation failed");
    if (download && item) {
      const href = URL.createObjectURL(await response.blob()), link = document.createElement("a");
      link.href = href; link.download = filename(item.url); link.click(); setTimeout(() => URL.revokeObjectURL(href), 1000);
    } else await bundles.refetch();
  } });
  const open = (instance: RNInstance, className?: string, console = false) => openFilePanel({
    id: `rn:${instance.handle}:${console ? "console" : className ?? "inspect"}`,
    component: console ? "reactNativeConsole" : "reactNative",
    title: console ? `Console / ${instance.handle}` : className ?? `React Native / ${instance.handle}`,
    params: { ...instance, module: className },
  });
  const path = bundlePath(details.data?.bundle);
  const term = search.toLowerCase();
  const modules = (details.data?.modules ?? []).filter((module) => `${module.name} ${module.className}`.toLowerCase().includes(term));
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex min-h-9 shrink-0 items-center gap-1 border-b pr-1">
    <Tabs value={tab} onValueChange={(value) => setTab(String(value))} className="min-w-0 flex-1"><TabsList variant="line" className="h-9 w-full"><TabsTrigger value="instances" className="flex-1">Instances / {instances.data?.length ?? 0}</TabsTrigger><TabsTrigger value="bundles" className="flex-1">Bundles / {bundles.data?.total ?? 0}</TabsTrigger></TabsList></Tabs>
      {tab === "bundles" && <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-xs" variant="ghost" aria-label="Clear bundles" disabled={!bundles.data?.logs.length || action.isPending} />}><Trash2 /></DropdownMenuTrigger><DropdownMenuContent><DropdownMenuItem onClick={() => action.mutate({})}>Clear all bundles</DropdownMenuItem></DropdownMenuContent></DropdownMenu>}
      <PanelActions><Button size="icon-xs" variant="ghost" title="Reload" aria-label="Reload" data-action="refresh" disabled={instances.isFetching || details.isFetching || bundles.isFetching} onClick={() => { void instances.refetch(); if (selected) void details.refetch(); void bundles.refetch(); }}><RefreshCw className={instances.isFetching || details.isFetching || bundles.isFetching ? "animate-spin" : ""} /></Button></PanelActions>
    </div>

    <Issues error={instances.error || details.error || bundles.error || action.error} issues={details.data?.issues} />
    {tab === "instances" ? <>
      <div className="max-h-40 shrink-0 overflow-auto border-b">
        {instances.isPending && <LoadingRows />}
        {instances.data?.map((instance) => <div key={instance.handle} className="flex min-w-0 items-center gap-1 px-2 py-2 hover:bg-muted/40">
          <button className="min-w-0 flex-1 rounded px-1 text-left text-xs aria-pressed:text-primary" type="button" aria-label={`${instance.arch} ${instance.className} ${instance.handle}`} aria-pressed={selected?.handle === instance.handle} onClick={() => setHandle(instance.handle)}>
            <span className="block truncate">{instance.className}</span><span className="mt-1 block font-mono text-[10px] text-muted-foreground">{instance.arch} / {instance.handle}{instance.handle === selected?.handle && details.data?.engine && ` / ${details.data.engine}`}</span>
          </button>
          <Button size="icon-xs" variant="ghost" aria-label={`Inspect ${instance.handle}`} title="Inspect" onClick={() => open(instance)}><Info /></Button>
          <Button size="icon-xs" variant="ghost" aria-label={`Bridge traffic ${instance.handle}`} title="Bridge traffic" onClick={() => openFilePanel({ id: `rn-traffic:${instance.handle}`, component: "reactTraffic", title: "React Native Traffic", params: { ...instance } })}><Activity /></Button>
          <Button size="icon-xs" variant="ghost" aria-label={`Console ${instance.handle}`} title="Console" onClick={() => open(instance, undefined, true)}><Code /></Button>
        </div>)}
      </div>
      {selected && <>
        <div className="flex shrink-0 items-center gap-2 border-b p-2"><div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label="Search native modules" placeholder="Search native modules" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-7 text-xs" /></div><span className="text-[11px] tabular-nums text-muted-foreground">{modules.length}</span></div>
        {details.isPending ? <LoadingRows /> : <RuntimeList label="React Native modules" items={modules} row={(module, index) => <>
          <Braces className="size-3.5 shrink-0 text-muted-foreground" />
          <button data-nav-index={index} type="button" aria-label={module.name} className="min-w-0 flex-1 text-left" disabled={!module.className} onClick={() => open(selected, module.className)}>
            <span className="block truncate text-xs">{module.name}</span><span className="mt-1 block truncate font-mono text-[10px] text-muted-foreground">{module.className || "Unresolved class"}</span>
          </button>
          <span title={module.initialized === null ? "Unknown initialization" : module.initialized ? "Initialized" : "Not initialized"} className={`size-1.5 shrink-0 rounded-full ${module.initialized ? "bg-emerald-500" : "bg-muted-foreground/40"}`} />
        </>} />}
      </>}
    </> : <>
      {path && <div className="border-b p-2"><div className="truncate pb-1 font-mono text-[11px] text-muted-foreground" title={path}>{filename(path)}</div><AnalyzeFile path={path} label="Analyze current bundle" /></div>}
      <RuntimeList loading={bundles.isPending} label="Hermes bundles" items={bundles.data?.logs ?? []} row={(bundle, index) => <>
      <button type="button" data-nav-index={index} className="min-w-0 flex-1 text-left" title={bundle.url} onClick={() => openFilePanel({ id: `hermes_analysis_${bundle.id}`, component: "hermesAnalysis", title: `HBC / ${filename(bundle.url)}`, params: { entryId: bundle.id, filename: filename(bundle.url) } })}>
        <span className="flex items-center gap-1 text-xs"><FileSearch className="size-3 shrink-0" /><span className="truncate">{filename(bundle.url)}</span></span><span className="mt-1 block font-mono text-[10px] text-muted-foreground">{bundle.hash.slice(0, 12)} / {(bundle.size / 1024).toFixed(1)} KiB</span>
      </button>
      <Button size="icon-xs" variant="ghost" title="Download" aria-label={`Download ${filename(bundle.url)}`} disabled={action.isPending} onClick={() => action.mutate({ item: bundle, download: true })}><Download /></Button>
      <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-xs" variant="ghost" aria-label={`Delete ${filename(bundle.url)}`} disabled={action.isPending} />}><Trash2 /></DropdownMenuTrigger><DropdownMenuContent><DropdownMenuItem onClick={() => action.mutate({ item: bundle })}>Delete bundle</DropdownMenuItem></DropdownMenuContent></DropdownMenu>
    </>} /></>}
  </div>;
}
