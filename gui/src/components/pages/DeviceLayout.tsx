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

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="native-chrome shrink-0 border-b border-border bg-background px-6">
        <div className="grid grid-cols-[minmax(0,1fr)_minmax(10rem,2fr)_auto] items-center gap-4 py-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,28rem)_minmax(0,1fr)]">
          <div className="min-w-0">
            <h1 className="truncate text-sm font-semibold">{info?.name || t("device")}</h1>
            <p className="min-h-4 truncate text-xs text-muted-foreground">
              {info && `${info.arch} ${info.os?.name ?? ""} ${info.os?.version ?? ""}`}
            </p>
          </div>
          <div className="relative mx-auto w-full max-w-md">
            <Search aria-hidden="true" className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="search"
              aria-label={searchLabel}
              placeholder={searchLabel}
              value={queries[view]}
              onChange={(e) => setQueries((prev) => ({ ...prev, [view]: e.target.value }))}
              className="pl-10"
            />
          </div>
          <nav aria-label={t("device")} className="flex justify-self-end rounded-md bg-muted/50 p-1">
          {(["apps", "processes"] as const).map((name) => (
            <NavLink
              key={name}
              to={{ pathname: `/list/${udid}/${name}`, search: params.toString() }}
              className={({ isActive }) => `rounded px-3 py-1 text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring/50 ${isActive ? "bg-accent text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"}`}
            >
              {t(name)}
            </NavLink>
          ))}
          </nav>
        </div>
      </header>
      <div key={view} className="min-h-0 flex-1 overflow-auto">
        <Outlet context={{ searchQuery: queries[view], platform, loading: isLoading, error } satisfies DeviceContext} />
      </div>
    </div>
  );
}
