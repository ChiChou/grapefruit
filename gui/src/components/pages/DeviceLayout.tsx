import { useState } from "react";
import { NavLink, Outlet, useLocation, useOutletContext, useParams, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Search } from "lucide-react";

import { Input } from "@/components/ui/input";
import type { DeviceInfo } from "@/types/device";
import { PageChrome } from "@/components/layout/PageChrome";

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
      <PageChrome
        context={<div className="w-64 min-w-0 leading-tight"><p className="truncate text-xs font-medium">{info?.name || t("device")}</p>{info && <div className="flex min-h-3 min-w-0 items-center text-[10px] text-muted-foreground"><span className="shrink-0">{info.arch}</span><span className="ml-2 min-w-0 truncate border-l pl-2">{info.os?.name} {info.os?.version}</span>{access && <span className="ml-2 shrink-0 border-l pl-2">{access}</span>}</div>}</div>}
        search={
          <div className="relative w-full max-w-md">
            <Search aria-hidden="true" className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              data-search
              type="search"
              aria-label={searchLabel}
              placeholder={searchLabel}
              value={queries[view]}
              onChange={(e) => setQueries((prev) => ({ ...prev, [view]: e.target.value }))}
              className="h-7 pl-9 text-xs"
            />
          </div>
        }
        actions={<nav aria-label={t("device")} className="flex rounded-md bg-muted/50 p-0.5">
          {(["apps", "processes"] as const).map((name) => (
            <NavLink
              key={name}
              to={{ pathname: `/list/${udid}/${name}`, search: params.toString() }}
              className={({ isActive }) => `rounded px-2.5 py-1 text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring/50 ${isActive ? "bg-accent text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"}`}
            >
              {t(name)}
            </NavLink>
          ))}
        </nav>}
      />
      <div key={view} className="min-h-0 flex-1 overflow-auto">
        <Outlet context={{ searchQuery: queries[view], platform, loading: isLoading, error } satisfies DeviceContext} />
      </div>
    </div>
  );
}
