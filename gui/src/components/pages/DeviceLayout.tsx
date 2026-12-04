import { useState } from "react";
import { NavLink, Outlet, useLocation, useOutletContext, useParams, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Search } from "lucide-react";

import { Input } from "@/components/ui/input";
import type { DeviceInfo } from "@/types/device";

interface DeviceContext {
  searchQuery: string;
  platform: "fruity" | "droid";
  loading: boolean;
  error: Error | null;
}

export function useDevice() {
  return useOutletContext<DeviceContext>();
}

export function DeviceLayout() {
  const { udid } = useParams();
  return <DeviceContent key={udid} />;
}

function DeviceContent() {
  const { udid } = useParams();
  const { t } = useTranslation();
  const { pathname } = useLocation();
  const [params] = useSearchParams();
  const view = pathname.endsWith("/processes") ? "processes" : "apps";
  const [queries, setQueries] = useState({ apps: "", processes: "" });
  const { data: info, isLoading, error } = useQuery<DeviceInfo, Error>({
    queryKey: ["deviceInfo", udid],
    queryFn: async ({ signal }) => {
      const res = await fetch(`/api/device/${udid}/info`, { signal });
      if (!res.ok) throw new Error(t("failed_to_fetch_device_info"));
      return res.json();
    },
    enabled: !!udid,
    staleTime: 30_000,
  });
  const requested = params.get("platform");
  const platform = requested === "droid" || requested === "fruity"
    ? requested
    : info?.os?.name?.toLowerCase().includes("android") ? "droid" : "fruity";
  const searchLabel = t(view === "apps" ? "search_apps" : "search_processes");
  const access = info?.access === "full" ? t("device_access_full") : info?.access === "jailed" ? t("device_access_jailed") : info?.access;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header role="toolbar" aria-label="Device toolbar" className="flex min-h-16 shrink-0 flex-wrap items-center gap-4 border-b px-5 py-3">
        <div className="min-w-48 flex-1">
          <h1 className="truncate text-sm font-medium">{info?.name || t("device")}</h1>
          {info && <div aria-label="Device details" className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground"><span>{info.arch}</span><span>{info.os?.name} {info.os?.version}</span>{access && <span>{access}</span>}</div>}
        </div>
        <div className="relative min-w-40 max-w-md flex-1">
          <Search aria-hidden="true" className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input data-search type="search" aria-label={searchLabel} placeholder={searchLabel} value={queries[view]} onChange={(e) => setQueries((prev) => ({ ...prev, [view]: e.target.value }))} className="h-8 pl-9 text-xs" />
        </div>
        <nav aria-label={t("device")} className="flex shrink-0 rounded-md bg-muted/50 p-0.5">
          {(["apps", "processes"] as const).map((name) => <NavLink key={name} to={{ pathname: `/list/${udid}/${name}`, search: params.toString() }} className={({ isActive }) => `rounded px-2.5 py-1.5 text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring/50 ${isActive ? "bg-accent text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"}`}>{t(name)}</NavLink>)}
        </nav>
      </header>
      <div key={view} className="min-h-0 flex-1 overflow-auto">
        <Outlet context={{ searchQuery: queries[view], platform, loading: isLoading, error } satisfies DeviceContext} />
      </div>
    </div>
  );
}
