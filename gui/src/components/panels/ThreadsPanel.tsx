import { Loading, LoadingRows } from "@/components/shared/Loading";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useMutation } from "@tanstack/react-query";
import { Download, Play, RefreshCw, Square } from "lucide-react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useSession, Status } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import type { Frame, Trace } from "@agent/common/threads";

export function ThreadsPanel({ open = true, available = true, trace, refresh }: { open?: boolean; available?: boolean; trace?: Trace | null; refresh?: () => Promise<unknown> }) {
  const { t } = useTranslation();
  const { fruity, droid, platform, status } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<number | null>(null);
  const [frames, setFrames] = useState<{ id: number; rows: Frame[] } | null>(null);
  const [tab, setTab] = useState("stack");
  const [duration, setDuration] = useState(5000);
  const scroll = useRef<HTMLDivElement>(null);
  const query = usePlatformQuery(["threads"], (api) => api.threads.list(), { enabled: open, refetchInterval: open ? 2000 : false });
  const threads = useMemo(() => (query.data ?? []).filter((thread) => `${thread.id} ${thread.name} ${thread.symbol} ${thread.moduleName}`.toLowerCase().includes(search.toLowerCase())), [query.data, search]);
  const rows = useVirtualizer({ count: threads.length, getScrollElement: () => scroll.current, estimateSize: () => 48, overscan: 8 });
  const keys = useList(scroll, { count: threads.length, scroll: (index) => rows.scrollToIndex(index) });
  const action = useMutation({ mutationFn: async (fn: () => Promise<unknown>) => { await fn(); await refresh?.(); } });
  const connected = !!api && status === Status.Ready;
  const ready = connected && available;
  const stack = (id: number, fuzzy = false) => action.mutate(async () => { const rows = await api!.threads.stack(id, fuzzy); setFrames({ id, rows }); setTab("stack"); });
  const download = () => {
    const value = tab === "trace" ? trace : frames;
    if (!value) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `thread-${tab === "trace" ? trace?.threadId : frames?.id}-${tab}.json`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const calls = trace?.calls ?? [];
  const detail = selected !== null || !!trace || !!frames;
  return <div className="flex min-h-0 flex-1 flex-col">
    {(query.error || action.error) && <p role="alert" className="border-b px-3 py-2 text-xs text-destructive">{(query.error || action.error)?.message}</p>}
    <div className="flex min-h-0 flex-1">
      <div className={`flex min-w-52 flex-col ${detail ? "w-[45%] shrink-0 border-r" : "flex-1"}`}>
        <div className="flex h-9 shrink-0 items-center gap-2 border-b px-2"><Input data-search aria-label={t("search_threads")} placeholder={t("search_threads")} value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 flex-1" /><span className="text-xs tabular-nums text-muted-foreground">{threads.length}</span><Button variant="ghost" size="icon-sm" data-action="refresh" aria-label={t("reload")} title={t("reload")} disabled={!connected || query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={`size-3.5 ${query.isFetching ? "animate-spin" : ""}`} /></Button></div><div ref={scroll} {...keys} className="min-h-0 flex-1 overflow-auto">{query.isPending && <LoadingRows /> }<div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => { const item = threads[row.index]; return <button type="button" data-nav-index={row.index} key={item.id} aria-pressed={selected === item.id} onClick={() => { setSelected(item.id); action.reset(); }} style={{ position: "absolute", top: row.start, height: row.size }} className={`tree-row w-full border-b border-border/40 px-3 py-1 text-left ${selected === item.id ? "bg-accent" : "hover:bg-accent/50"}`}><div className="flex items-center gap-2 text-xs"><span className="font-mono">{item.id}</span><span className="min-w-0 flex-1 truncate">{item.name}</span><span className={`text-[11px] ${item.state === "running" ? "text-emerald-500" : "text-muted-foreground"}`}>{t(`thread_state_${item.state}`, item.state)}</span></div><div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground" title={item.symbol ?? item.pc}>{item.symbol ?? item.pc}</div></button>; })}</div></div></div>
      {detail && <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex min-h-9 shrink-0 flex-wrap items-center gap-1 border-b px-2 py-1">
          <Tabs value={tab} onValueChange={(value) => setTab(String(value))}><TabsList><TabsTrigger value="stack">{t("thread_stack")}</TabsTrigger><TabsTrigger value="trace">{t("thread_calls")}</TabsTrigger></TabsList></Tabs>
          <Button size="icon-xs" variant="ghost" aria-label={t("thread_stack")} title={t("thread_stack")} disabled={!selected || !ready || action.isPending} onClick={() => selected && stack(selected)}><RefreshCw className={`size-3.5 ${action.isPending ? "animate-spin" : ""}`} /></Button>
          <select aria-label={t("trace_duration")} className="h-7 bg-transparent text-xs" value={duration} onChange={(event) => setDuration(Number(event.target.value))}>{[1000, 5000, 10000, 30000].map((value) => <option key={value} value={value}>{value / 1000}s</option>)}</select>
          {trace?.active ? <Button size="sm" variant="ghost" disabled={!ready || action.isPending} onClick={() => action.mutate(() => api!.threads.stop(trace.id))}><Square className="size-3" />{t("stop")}</Button> : <Button size="sm" variant="ghost" disabled={!selected || !ready || action.isPending} onClick={() => action.mutate(async () => { await api!.threads.start(selected!, duration); setTab("trace"); })}><Play className="size-3" />Stalker</Button>}
          <Button size="icon-xs" variant="ghost" className="ml-auto" aria-label={t("export")} title={t("export")} disabled={tab === "trace" ? !trace : !frames} onClick={download}><Download className="size-3.5" /></Button></div>
        {tab === "trace" && trace && <div className="border-b px-3 py-2 text-[11px] text-muted-foreground">TID {trace.threadId} · {trace.total.toLocaleString()} {t("thread_calls")} · {t(`trace_${trace.reason}`)}{trace.truncated && ` · ${t("trace_limited")}`}</div>}
        <div className="min-h-0 flex-1 overflow-auto px-3 py-1">
          {action.isPending && <Loading />}
          {tab === "stack" ? frames ? <><div className="py-1 text-[11px] text-muted-foreground">TID {frames.id}</div>{!frames.rows.length && <Button size="sm" variant="ghost" disabled={action.isPending} onClick={() => stack(frames.id, true)}>{t("thread_fuzzy")}</Button>}{frames.rows.map((frame, index) => <div key={`${frame.address}:${index}`} className="border-b border-border/40 py-2"><div className="truncate font-mono text-xs" title={frame.name ?? frame.address}>{index} · {frame.name ?? frame.address}</div><div className="truncate font-mono text-[11px] text-muted-foreground">{frame.address} {frame.module}</div></div>)}</> : <p className="py-3 text-xs text-muted-foreground">{t("select_item")}</p> : calls.map((call) => <div key={call.address} className="flex items-start gap-3 border-b border-border/40 py-2"><span className="w-12 shrink-0 text-right font-mono text-xs tabular-nums">{call.count}</span><div className="min-w-0"><div className="truncate font-mono text-xs" title={call.name ?? call.address}>{call.name ?? call.address}</div><div className="truncate font-mono text-[11px] text-muted-foreground">{call.address} {call.module}</div></div></div>)}
        </div>
      </div>}
    </div>
  </div>;
}
