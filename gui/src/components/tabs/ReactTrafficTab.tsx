import { useEffect, useMemo, useState } from "react";
import { Download, Play, RefreshCw, Square } from "lucide-react";
import { useMutation } from "@tanstack/react-query";
import { usePlatformQuery } from "@/lib/queries";
import { useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import type { RNInstance } from "@agent/common/hermes";
import type { Traffic, TrafficAction } from "@agent/common/rn-traffic";
import type { ViewProps } from "@/lib/workspace";
import { BridgeSequence } from "@/components/shared/BridgeSequence";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Loading } from "@/components/shared/Loading";

export function ReactTrafficTab({ params }: ViewProps<RNInstance>) {
  const { platform, fruity, droid } = useSession(), { openFilePanel } = useDock();
  const api = platform === "droid" ? droid : fruity;
  const [capture, setCapture] = useState<Traffic | null>(null), [search, setSearch] = useState(""), [selected, select] = useState<number | null>(null);
  const query = usePlatformQuery(["rn-traffic", params.handle, params.arch], (api) => api.rn.traffic(params.handle, params.arch));
  const details = usePlatformQuery(["rnInspect", params.handle, params.arch], (api) => api.rn.inspect(params.handle, params.arch));
  const action = useMutation({ mutationFn: (action: TrafficAction) => api!.rn.traffic(params.handle, params.arch, action), onSuccess: setCapture });
  const value = capture ?? query.data;
  const [now, setNow] = useState(Date.now());
  useEffect(() => { if (!value?.active) return; const timer = setInterval(() => { setNow(Date.now()); if (Date.now() >= value.expires) clearInterval(timer); }, 1000); return () => clearInterval(timer); }, [value?.active, value?.expires]);
  const active = !!value?.active && now < value.expires;
  const entries = useMemo(() => (value?.items ?? []).filter((item) => `${item.channel} ${item.method}`.toLowerCase().includes(search.toLowerCase())).map((item) => ({ ...item, timestamp: new Date(item.capturedAt), event: { capturedAt: item.capturedAt } })), [value, search]);
  const entry = entries.find((item) => item.id === selected);
  const module = details.data?.modules.find((item) => item.name === entry?.channel);
  function download() { const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" })); const link = document.createElement("a"); link.href = url; link.download = "react-native-bridge.json"; link.click(); URL.revokeObjectURL(url); }
  if (query.isPending) return <Loading />;
  return <div className="@container flex h-full min-h-0 flex-col"><div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1 text-xs">
    <Button variant="ghost" size="xs" disabled={!value?.available || action.isPending} onClick={() => { if (!active) select(null); setNow(Date.now()); action.mutate(active ? "stop" : "start"); }}>{active ? <Square /> : <Play />}{active ? "Stop" : "Capture 60 s"}</Button>
    <Button variant="ghost" size="icon-xs" aria-label="Read bridge capture" title="Read captured messages" disabled={!value?.available || action.isPending} onClick={() => action.mutate("read")}><RefreshCw className={action.isPending ? "animate-spin" : ""} /></Button>
    <Input aria-label="Filter bridge messages" placeholder="Module or method…" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 min-w-28 max-w-xs flex-1 text-xs" /><span className="text-muted-foreground">{entries.length} messages{value?.dropped ? ` · ${value.dropped} omitted` : ""}{active ? ` · ${Math.min(60,Math.max(0,Math.ceil((value!.expires-now)/1000)))} s` : ""}</span><Button variant="ghost" size="icon-xs" aria-label="Export bridge capture" title="Export capture" disabled={!value?.items.length} onClick={download}><Download /></Button>
  </div>
  {(query.error || action.error) && <p role="alert" className="border-b p-3 text-xs text-destructive">{(query.error || action.error)?.message}</p>}
  {!value?.available ? <p className="p-3 text-xs text-muted-foreground">{value?.reason}</p> : <>
    <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row"><BridgeSequence entries={entries} selected={selected} select={select} lanes={["JavaScript", "Native"]} left="js" />
    {entry && <aside aria-label="React bridge payload" className="max-h-[40%] overflow-auto border-t p-3 text-xs @[1000px]:max-h-none @[1000px]:w-80 @[1000px]:border-l @[1000px]:border-t-0"><div className="flex items-center gap-2"><h2 className="min-w-0 flex-1 truncate font-mono" title={entry.channel}>{entry.channel}</h2><Button size="xs" variant="ghost" onClick={() => select(null)}>Close</Button></div><p className="my-2 break-all font-mono">{entry.method}</p>{module?.className && <Button size="xs" variant="secondary" onClick={() => openFilePanel({ id: `rn:${params.handle}:${module.className}`, component: "reactNative", title: module.name, params: { ...params, module: module.className } })}>Native module</Button>}<pre className="mt-3 overflow-auto whitespace-pre-wrap break-all rounded border p-2 font-mono">{JSON.stringify(entry.args, null, 2)}</pre></aside>}
    </div>
  </>}</div>;
}
