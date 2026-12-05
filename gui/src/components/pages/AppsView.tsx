import { useList } from "@/lib/use-list";
import { useEffect, useRef, useState } from "react";
import { useParams, Link, useSearchParams, useNavigate } from "react-router";
import { useTranslation } from "react-i18next";
import { AlertCircleIcon, Grid2X2, LayoutList, Image, Plug, Play, MoreHorizontal } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { Skeleton } from "@/components/ui/skeleton";
import { Badge } from "@/components/ui/badge";
import { Slider } from "@/components/ui/slider";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { useDevice } from "./DeviceLayout";
import { PageChrome } from "@/components/layout/PageChrome";

interface Application { name: string; identifier: string; pid: number }

export function AppsView() {
  const [prefs, setPrefs] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem("apps-view") ?? "{}");
      return { view: saved.view === "above" ? "above" : "beside", size: typeof saved.size === "number" ? Math.max(32, Math.min(96, saved.size)) : 48 };
    } catch { return { view: "beside", size: 48 }; }
  });
  useEffect(() => { localStorage.setItem("apps-view", JSON.stringify(prefs)); }, [prefs]);
  const { udid } = useParams();
  const navigate = useNavigate();
  const { t } = useTranslation();
  const [searchParams] = useSearchParams();
  const platformParam = searchParams.get("platform");
  const { searchQuery, platform, loading: infoLoading, error: infoError } = useDevice();

  const {
    data: apps = [],
    isLoading: appsLoading,
    error: appsError,
  } = useQuery<Application[], Error>({
    queryKey: ["apps", udid, platformParam],
    queryFn: async ({ signal }) => {
      const url = platformParam
        ? `/api/device/${udid}/apps?platform=${platformParam}`
        : `/api/device/${udid}/apps`;
      const res = await fetch(url, { signal });
      if (!res.ok) throw new Error(t("failed_to_fetch_apps"));
      return res.json();
    },
    enabled: !!udid,
  });

  const loading = infoLoading || appsLoading;
  const error = infoError || appsError;

  const filteredApps = apps.filter((app) => {
    const query = searchQuery.toLowerCase();
    return (
      app.name.toLowerCase().includes(query) ||
      app.identifier.toLowerCase().includes(query)
    );
  });


  const above = prefs.view === "above";
  const filtering = !!searchQuery.trim();
  const root = useRef<HTMLDivElement>(null);
  const keys = useList(root, { count: filteredApps.length, grid: true });
  const layout = { gridTemplateColumns: `repeat(auto-fill, minmax(min(100%, ${prefs.size + (above ? 112 : 240)}px), 1fr))` };
  return <div className="flex h-full min-h-0 flex-col">
    <PageChrome status={<div className="flex h-6 w-full items-center gap-3 px-3 text-[11px] text-muted-foreground">
      <span className="mr-auto tabular-nums">{loading ? t("loading") : filtering ? t("apps_filtered_count", { filtered: filteredApps.length, total: apps.length }) : t("apps_count", { count: apps.length })}</span>
      <div role="group" aria-label={t("apps_view")} className="flex gap-0.5">
        {([["beside", LayoutList], ["above", Grid2X2]] as const).map(([view, Icon]) => <button type="button" key={view} title={t(`apps_view_${view}`)} aria-label={t(`apps_view_${view}`)} aria-pressed={prefs.view === view} onClick={() => setPrefs((p) => ({ ...p, view }))} className={`flex size-5 items-center justify-center rounded outline-none focus-visible:ring-2 focus-visible:ring-ring ${prefs.view === view ? "bg-accent text-foreground" : "hover:text-foreground"}`}><Icon className="size-3" /></button>)}
      </div>
      <div className="flex w-28 items-center gap-2" title={t("apps_icon_size")}><Image aria-hidden className="size-2.5 shrink-0" /><Slider aria-label={t("apps_icon_size")} min={32} max={96} step={8} value={[prefs.size]} onValueChange={(value) => setPrefs((p) => ({ ...p, size: Array.isArray(value) ? value[0] : value }))} /><Image aria-hidden className="size-3.5 shrink-0" /></div>
    </div>} />
    <div className="min-h-0 flex-1 overflow-auto p-6 lg:p-8">
      {error ? <Alert variant="destructive" className="mx-auto max-w-md"><AlertCircleIcon /><AlertTitle>{t("error")}</AlertTitle><AlertDescription>{error.message}</AlertDescription></Alert> :
        <div ref={root} {...keys} role="list" aria-label={t("apps")} className="grid content-start gap-x-4 gap-y-3" style={layout}>
          {loading ? Array.from({ length: 20 }, (_, i) => <div key={i} className={`flex items-center gap-3 p-3 ${above ? "flex-col" : ""}`}><Skeleton style={{ width: prefs.size, height: prefs.size }} className="shrink-0 rounded-xl" /><div className={`min-w-0 space-y-2 ${above ? "flex w-full flex-col items-center" : "flex-1"}`}><Skeleton className="h-4 w-28 max-w-full" /><Skeleton className="h-3 w-40 max-w-full" /></div></div>) : filteredApps.map((app, index) =>
            <div role="listitem" key={app.identifier} className="group relative min-w-0">
              <Link data-nav-index={index} to={`/workspace/${platform}/${udid}/app/${app.identifier}${app.pid > 0 ? "?action=attach" : ""}`} title={`${app.name}\n${app.identifier}`} className={`flex min-w-0 items-center gap-3 rounded-md px-4 py-4 outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring/50 ${above ? "h-full flex-col py-5 text-center" : "h-full"}`}>
                <div className="relative shrink-0">
                  <img src={`/api/device/${udid}/icon/${app.identifier}`} alt="" loading="lazy" style={{ width: prefs.size, height: prefs.size, borderRadius: "23%" }} className="object-contain" onError={(e) => { e.currentTarget.onerror = null; e.currentTarget.src = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='48' height='48'%3E%3Crect width='48' height='48' rx='10' fill='%23888'/%3E%3C/svg%3E"; }} />
                  {app.pid !== 0 && <Badge title={`PID ${app.pid}`} aria-label={`PID ${app.pid}`} className="absolute -right-1 -top-1 bg-green-500 px-1 py-0 font-mono text-[11px] tabular-nums text-black">{app.pid}</Badge>}
                </div>
                <div className={`min-w-0 space-y-1 ${above ? "w-full" : "flex-1"}`}>
                  <span className="block truncate text-sm font-medium">{app.name}</span>
                  <span className="block truncate text-xs text-muted-foreground">{app.identifier}</span>
                </div>
              </Link>
              <DropdownMenu>
                <DropdownMenuTrigger aria-label={t("app_actions", { defaultValue: "Actions for {{name}}", name: app.name })} className="absolute right-1 top-1 flex size-7 items-center justify-center rounded bg-background/90 opacity-0 hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring group-hover:opacity-100 group-focus-within:opacity-100 data-popup-open:opacity-100 [@media(hover:none)]:opacity-100"><MoreHorizontal aria-hidden="true" className="size-4" /></DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="min-w-40">
                  <DropdownMenuItem disabled={app.pid <= 0} onClick={() => navigate(`/workspace/${platform}/${udid}/app/${app.identifier}?action=attach`)}><Plug className="size-4" />{t("app_attach", "Attach")}</DropdownMenuItem>
                  <DropdownMenuItem title={app.pid > 0 ? t("app_relaunch_hint", "Stop the running process and start a fresh session.") : undefined} onClick={() => navigate(`/workspace/${platform}/${udid}/app/${app.identifier}?action=launch`)}><Play className="size-4" />{t("app_spawn", "Spawn")}</DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>)}
        </div>}
      {!loading && !error && !filteredApps.length && <p role="status" className="py-8 text-center text-sm text-muted-foreground">{t(searchQuery ? "no_apps_matching_search" : "no_apps_found")}</p>}
    </div>
  </div>;
}
