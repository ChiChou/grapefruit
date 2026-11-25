import { useRef, useState } from "react";
import { Link, useLocation, useMatch, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Check, ChevronDown, ExternalLink, Loader2, MonitorSmartphone, RefreshCw, Search, Smartphone, Terminal } from "lucide-react";
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import type { DeviceInfo } from "@/types/device";

interface Device {
  id: string;
  name: string;
}

interface Target {
  name: string;
  pid: number;
  identifier?: string;
  path?: string;
}

async function read<T>(url: string, message: string, signal: AbortSignal): Promise<T> {
  const res = await fetch(url, { signal });
  if (!res.ok) throw new Error(message);
  return res.json();
}

const focus = "outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function TargetPicker() {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const search = useRef<HTMLInputElement>(null);
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger className={`flex h-7 items-center gap-1.5 rounded px-2 text-xs text-muted-foreground hover:bg-accent hover:text-foreground data-popup-open:bg-accent data-popup-open:text-foreground ${focus}`}>
        <MonitorSmartphone className="size-3.5" />{t("file_targets")}<ChevronDown className="size-3" />
      </PopoverTrigger>
      <PopoverContent align="start" sideOffset={8} initialFocus={search} className="w-[440px] max-w-[calc(100vw-2rem)] gap-0 overflow-hidden p-0">
        <PopoverTitle className="sr-only">{t("file_targets")}</PopoverTitle>
        {open && <Picker search={search} close={() => setOpen(false)} />}
      </PopoverContent>
    </Popover>
  );
}

function Picker({ search, close }: { search: React.RefObject<HTMLInputElement | null>; close: () => void }) {
  const { t } = useTranslation();
  const current = useMatch("/workspace/:platform/:device/:mode/:target/*")?.params;
  const listing = useMatch("/list/:udid/*")?.params;
  const location = useLocation();
  const [params] = useSearchParams();
  const routeDevice = current?.device ?? listing?.udid;
  const [selected, setSelected] = useState(routeDevice);
  const [view, setView] = useState<"apps" | "processes">(current?.mode === "daemon" || location.pathname.endsWith("/processes") ? "processes" : "apps");
  const [queries, setQueries] = useState({ apps: "", processes: "" });
  const list = useRef<HTMLUListElement>(null);
  const devices = useQuery({
    queryKey: ["devices"],
    queryFn: ({ signal }) => read<Device[]>("/api/devices", t("failed_to_fetch_devices"), signal),
    refetchInterval: 5000,
  });
  const device = devices.data?.find((item) => item.id === selected)?.id ?? devices.data?.[0]?.id;
  const info = useQuery({
    queryKey: ["deviceInfo", device],
    queryFn: ({ signal }) => read<DeviceInfo>(`/api/device/${encodeURIComponent(device!)}/info`, t("failed_to_fetch_device_info"), signal),
    enabled: !!device,
    staleTime: 30_000,
  });
  const override = device === routeDevice ? params.get("platform") : null;
  const platform = device === current?.device ? current?.platform
    : override === "droid" || override === "fruity" ? override
    : info.data?.os?.name?.toLowerCase().includes("android") ? "droid" : "fruity";
  const targets = useQuery({
    queryKey: view === "apps" ? ["apps", device, override] : ["processes", device],
    queryFn: ({ signal }) => read<Target[]>(`/api/device/${encodeURIComponent(device!)}/${view}${view === "apps" && override ? `?platform=${encodeURIComponent(override)}` : ""}`, t(view === "apps" ? "failed_to_fetch_apps" : "failed_to_fetch_processes"), signal),
    enabled: !!device && !!info.data,
    refetchInterval: 5000,
  });
  const mode = view === "apps" ? "app" : "daemon";
  const id = (item: Target) => mode === "app" ? item.identifier! : String(item.pid);
  const active = (item: Target) => current?.device === device && current?.mode === mode && current?.target === id(item);
  const query = queries[view].trim().toLowerCase();
  const rows = (targets.data ?? []).filter((item) => [item.name, item.identifier, item.path, String(item.pid)].some((value) => value?.toLowerCase().includes(query)))
    .sort((a, b) => Number(active(b)) - Number(active(a)) || Number(b.pid > 0) - Number(a.pid > 0) || a.name.localeCompare(b.name));
  const error = devices.error ?? info.error ?? targets.error;
  const loading = devices.isLoading || (!!device && (info.isLoading || targets.isLoading));
  const refreshing = devices.isFetching || info.isFetching || targets.isFetching;
  const searchLabel = t(view === "apps" ? "search_apps" : "search_processes");
  const empty = query ? t("no_results") : t(view === "apps" ? "no_apps_found" : "no_processes_found");
  const refresh = () => {
    void devices.refetch();
    if (device) void info.refetch();
    if (device && info.data) void targets.refetch();
  };

  return (
    <>
      <div className="flex items-center gap-2 border-b p-2">
        <Select value={device ?? null} onValueChange={(value) => { if (value) { setSelected(value); setQueries({ apps: "", processes: "" }); } }}>
          <SelectTrigger size="sm" aria-label={t("device")} disabled={!devices.data?.length} className="min-w-0 flex-1 border-0 bg-transparent shadow-none">
            <MonitorSmartphone className="size-4 text-muted-foreground" />
            <SelectValue className="min-w-0 truncate">{devices.data?.find((item) => item.id === device)?.name ?? t("devices")}</SelectValue>
          </SelectTrigger>
          <SelectContent alignItemWithTrigger={false}>
            {devices.data?.map((item) => <SelectItem key={item.id} value={item.id}>{item.name}</SelectItem>)}
          </SelectContent>
        </Select>
        <div role="group" aria-label={t("file_targets")} className="flex shrink-0 rounded bg-muted/50 p-0.5">
          {(["apps", "processes"] as const).map((item) => <button key={item} type="button" aria-pressed={view === item} onClick={() => setView(item)} className={`rounded px-2 py-1 text-xs ${focus} ${view === item ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground"}`}>{t(item)}</button>)}
        </div>
      </div>
      <div className="relative m-2">
        <Search className="pointer-events-none absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
        <Input ref={search} type="search" aria-label={searchLabel} placeholder={searchLabel} value={queries[view]} className="h-9 pl-8 text-sm" onChange={(event) => setQueries((prev) => ({ ...prev, [view]: event.target.value }))}
          onKeyDown={(event) => {
            const first = list.current?.querySelector<HTMLAnchorElement>("a[data-target]");
            if (event.key === "ArrowDown") { event.preventDefault(); first?.focus(); }
            if (event.key === "Enter") { event.preventDefault(); first?.click(); }
          }} />
      </div>
      <div className="max-h-[min(360px,60vh)] min-h-24 overflow-y-auto overscroll-contain" aria-busy={loading}>
        {error ? <p role="alert" className="px-4 py-6 text-center text-xs text-destructive">{error.message}</p>
          : loading ? <p role="status" className="flex items-center justify-center gap-2 py-6 text-xs text-muted-foreground"><Loader2 className="size-4 animate-spin" />{t("loading")}</p>
          : !device ? <p role="status" className="py-6 text-center text-xs text-muted-foreground">{t("no_devices_found")}</p>
          : rows.length === 0 ? <p role="status" className="py-6 text-center text-xs text-muted-foreground">{empty}</p>
          : <ul ref={list} aria-label={t(view)} className="px-1 pb-1" onKeyDown={(event) => {
            if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
            const links = Array.from(event.currentTarget.querySelectorAll<HTMLAnchorElement>("a[data-target]"));
            const index = links.indexOf(document.activeElement as HTMLAnchorElement);
            if (index < 0) return;
            event.preventDefault();
            const next = index + (event.key === "ArrowDown" ? 1 : -1);
            if (next < 0) search.current?.focus();
            else links[Math.min(next, links.length - 1)]?.focus();
          }}>
            {rows.map((item) => {
              const isActive = active(item);
              const href = `/workspace/${platform}/${encodeURIComponent(device!)}/${mode}/${encodeURIComponent(id(item))}${mode === "daemon" ? `?name=${encodeURIComponent(item.name)}` : ""}`;
              return <li key={id(item)} className="group flex items-center rounded hover:bg-accent/60 focus-within:bg-accent/60">
                <Link data-target to={isActive ? location : href} aria-current={isActive ? "page" : undefined} onClick={close} title={item.identifier ?? item.path ?? item.name} className={`flex min-w-0 flex-1 items-center gap-2.5 rounded px-2 py-2 ${focus}`}>
                  <span className="relative flex size-8 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-muted text-muted-foreground">
                    {mode === "app" ? <><Smartphone className="size-4" /><img src={`/api/device/${encodeURIComponent(device!)}/icon/${encodeURIComponent(item.identifier!)}`} alt="" loading="lazy" className="absolute inset-0 size-8 object-contain" onError={(event) => { event.currentTarget.style.visibility = "hidden"; }} /></> : <Terminal className="size-4" />}
                  </span>
                  <span className="min-w-0 flex-1"><span className="block truncate text-sm">{item.name}</span><span className="block truncate text-[11px] text-muted-foreground">{item.identifier ?? item.path ?? `PID ${item.pid}`}</span></span>
                  {isActive ? <Check aria-label={t("target_current")} className="size-3.5 shrink-0 text-primary" /> : item.pid > 0 && <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{item.pid}</span>}
                </Link>
                {!isActive && <Link to={href} target="_blank" rel="noopener" onClick={close} aria-label={`${t("file_new_window")} · ${item.name}`} title={t("file_new_window")} className={`mr-1 rounded p-2 text-muted-foreground opacity-0 hover:text-foreground focus:opacity-100 group-hover:opacity-100 group-focus-within:opacity-100 ${focus}`}><ExternalLink className="size-3.5" /></Link>}
              </li>;
            })}
          </ul>}
      </div>
      <div className="flex items-center justify-between border-t px-2 py-1.5 text-xs text-muted-foreground">
        <Link to="/" target={current ? "_blank" : undefined} rel="noopener" onClick={close} className={`flex items-center gap-1.5 rounded px-2 py-1 hover:bg-accent hover:text-foreground ${focus}`}>{t("target_manage_devices")}{current && <ExternalLink className="size-3" />}</Link>
        <button type="button" onClick={refresh} disabled={refreshing} aria-label={t("reload")} className={`rounded p-1.5 hover:bg-accent hover:text-foreground disabled:opacity-50 ${focus}`}><RefreshCw className={`size-3.5 ${refreshing ? "animate-spin" : ""}`} /></button>
      </div>
    </>
  );
}
