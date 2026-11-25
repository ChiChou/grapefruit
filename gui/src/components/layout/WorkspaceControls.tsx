import { useCallback, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Anchor, MapPin, Loader2, Trash2, Cpu } from "lucide-react";
import { Status, useSession } from "@/context/SessionContext";
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";
import { Button } from "@/components/ui/button";
import { FruityGeolocationPanel, type Point } from "../panels/FruityGeolocationPanel";

import { ThreadsPanel } from "../panels/ThreadsPanel";

const trigger = "flex h-7 items-center gap-1.5 rounded px-2 text-xs text-muted-foreground outline-none hover:bg-accent hover:text-foreground focus-visible:ring-1 focus-visible:ring-ring data-popup-open:bg-accent";

export function WorkspaceControls() {
  const { t } = useTranslation();
  const { platform, fruity, droid, status, device, pid, socket } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const [host, setHost] = useState<HTMLElement | null>(null);
  useEffect(() => { setHost(document.getElementById("workspace-controls")); }, []);
  const [point, setPoint] = useState<Point | null>(null);
  const [locationOpen, setLocationOpen] = useState(false);
  const [threadsOpen, setThreadsOpen] = useState(false);
  const [threadsMounted, setThreadsMounted] = useState(false);
  useEffect(() => { if (threadsOpen) setThreadsMounted(true); }, [threadsOpen]);
  const trace = useQuery({ queryKey: ["thread-trace", device, pid, socket?.id], queryFn: () => api!.threads.trace(), enabled: !!api && status === Status.Ready && threadsMounted, refetchInterval: (query) => query.state.error ? false : 1000, retry: false });
  const oldAgent = !!trace.error?.message.includes("threads.trace not found");
  const [hooksOpen, setHooksOpen] = useState(false);
  useEffect(() => {
    const open = (event: Event) => {
      const name = (event as CustomEvent<string>).detail;
      if (name === "threads") setThreadsOpen(true);
      if (name === "hooks") setHooksOpen(true);
      if (name === "location") setLocationOpen(true);
    };
    window.addEventListener("workspace:control", open);
    return () => window.removeEventListener("workspace:control", open);
  }, []);
  const query = useQuery({
    queryKey: ["workspace-hooks", device, pid, socket?.id],
    queryFn: async () => {
      const [pins, hooks] = await Promise.all([api!.pins.list(), api!.hook.userHooks()]);
      return { pins, hooks };
    },
    enabled: !!api && status === Status.Ready,
    refetchInterval: hooksOpen ? 1500 : 5000,
    gcTime: 0,
  });
  const { refetch } = query;
  useEffect(() => {
    if (query.data) window.dispatchEvent(new CustomEvent("pins:changed", { detail: query.data.pins }));
  }, [query.data]);
  useEffect(() => {
    const refresh = () => void refetch();
    window.addEventListener("hooks:refresh", refresh);
    return () => window.removeEventListener("hooks:refresh", refresh);
  }, [refetch]);
  const mutation = useMutation({ mutationFn: async (action: () => Promise<unknown>) => { await action(); await refetch(); } });
  const locate = useCallback(async (value: Point | null) => {
    if (status !== Status.Ready || !fruity) throw new Error(t("disconnected"));
    if (value) await fruity.geolocation.fake(value[0], value[1]); else await fruity.geolocation.dismiss();
    setPoint(value);
  }, [fruity, status, t]);
  const count = (query.data?.pins.filter((pin) => pin.active).length ?? 0) + (query.data?.hooks.length ?? 0);
  if (!host) return null;
  return createPortal(<>
    <Popover open={threadsOpen} onOpenChange={setThreadsOpen}>
      <PopoverTrigger className={trigger} aria-label={t("Threads")} title={t("Threads")}><Cpu className="size-3.5" />{t("Threads")}{trace.data?.active && <span className="size-1.5 rounded-full bg-emerald-500" />}</PopoverTrigger>
      <PopoverContent keepMounted align="end" className="h-[min(620px,80vh)] w-[min(900px,94vw)] gap-0 overflow-hidden p-0"><PopoverTitle className="sr-only">{t("Threads")}</PopoverTitle>{trace.error && <div role="alert" className="flex shrink-0 items-center gap-2 border-b p-3 text-xs"><span className="min-w-0 flex-1 text-muted-foreground">{oldAgent ? t("threads_agent_outdated") : trace.error.message}</span>{oldAgent && <Button size="xs" variant="secondary" onClick={() => window.location.reload()}>{t("reload_workspace")}</Button>}</div>}{threadsMounted && <ThreadsPanel open={threadsOpen} available={!oldAgent} trace={trace.data} refresh={trace.refetch} />}</PopoverContent>
    </Popover>
    {platform === "fruity" && <Popover open={locationOpen} onOpenChange={setLocationOpen}>
      <PopoverTrigger className={trigger} aria-label={t("simulated_location")} title={t("simulated_location")}><MapPin className={`size-3.5 ${point ? "text-emerald-500" : ""}`} /><span>{t("location")}</span>{point && <span className="size-1.5 rounded-full bg-emerald-500" />}</PopoverTrigger>
      <PopoverContent align="end" className="h-[min(560px,80vh)] w-[min(760px,90vw)] gap-0 overflow-hidden p-0">
        <PopoverTitle className="sr-only">{t("simulated_location")}</PopoverTitle>
        {locationOpen && <FruityGeolocationPanel point={point} onSelect={locate} disabled={status !== Status.Ready} />}
      </PopoverContent>
    </Popover>}
    <Popover open={hooksOpen} onOpenChange={setHooksOpen}>
      <PopoverTrigger className={trigger} aria-label={`${t("hooks")} · ${count}`} title={t("hooks")}><Anchor className="size-3.5" />{t("hooks")}<span className={`font-mono tabular-nums ${count ? "text-emerald-500" : ""}`}>{count}</span></PopoverTrigger>
      <PopoverContent align="end" className="max-h-[min(600px,80vh)] w-[min(480px,90vw)] gap-0 overflow-hidden p-0">
        <div className="flex h-10 shrink-0 items-center border-b px-3"><PopoverTitle className="text-xs">{t("hooks")}</PopoverTitle><span className="ml-auto text-xs text-muted-foreground">{count} {t("active")}</span></div>
        <div className="min-h-0 overflow-auto p-2">
          {query.isLoading && <Loader2 className="m-3 size-4 animate-spin" />}
          {(query.error || mutation.error) && <p role="alert" className="p-2 text-xs text-destructive">{(query.error || mutation.error)?.message}</p>}
          <div className="px-2 py-2 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">{t("hook_builtin")}</div>
          {query.data?.pins.filter((pin) => pin.available || pin.active).sort((a, b) => Number(b.active) - Number(a.active) || a.id.localeCompare(b.id)).map((pin) => <div key={pin.id} className="flex min-h-9 items-center gap-3 rounded px-2 hover:bg-muted/50"><span className="flex-1 font-mono text-xs">{pin.id}</span><Switch aria-label={pin.id} checked={pin.active} disabled={status !== Status.Ready || mutation.isPending} onCheckedChange={(enabled) => mutation.mutate(() => enabled ? api!.pins.start(pin.id) : api!.pins.stop(pin.id))} /></div>)}
          <div className="mt-2 border-t px-2 py-2 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">{t("hook_user")}</div>
          {query.data?.hooks.map((hook, i) => <div key={i} className="flex min-h-9 items-center gap-2 rounded px-2 hover:bg-muted/50"><span className="min-w-0 flex-1 truncate font-mono text-xs" title={hook.name}>{"cls" in hook && hook.cls ? `${hook.cls} ` : hook.module ? `${hook.module}!` : ""}{hook.name}</span><Button size="icon-xs" variant="ghost" aria-label={`${t("remove")} ${hook.name}`} disabled={status !== Status.Ready || mutation.isPending} onClick={() => mutation.mutate(() => "cls" in hook && hook.type === "objc" && hook.cls ? fruity!.objc.unswizzle(hook.cls, hook.name) : api!.native.unhook(hook.module ?? null, hook.name))}><Trash2 className="size-3.5" /></Button></div>)}
          {query.data && !query.data.hooks.length && <p className="px-2 py-2 text-xs text-muted-foreground">{t("hook_user_no_hooks")}</p>}
        </div>
      </PopoverContent>
    </Popover>
  </>, host);
}
