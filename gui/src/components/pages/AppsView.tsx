import { useParams, Link, useSearchParams } from "react-router";
import { useTranslation } from "react-i18next";
import { AlertCircleIcon } from "lucide-react";
import { useQuery } from "@tanstack/react-query";

import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";

interface Application {
  name: string;
  identifier: string;
  pid: number;
}

import { useDevice } from "./DeviceLayout";

function AppCardSkeleton() {
  return (
    <div className="min-w-0 rounded-lg px-3 py-4">
      <div className="mb-3 flex items-center justify-center">
        <Skeleton className="h-16 w-16 rounded-2xl" />
      </div>
      <div className="space-y-1 text-center">
        <Skeleton className="mx-auto h-5 w-24" />
        <Skeleton className="mx-auto h-3 w-28" />
      </div>
    </div>
  );
}

interface AppCardProps {
  app: Application;
  udid: string;
  platform: "fruity" | "droid";
}

function AppCard({ app, udid, platform }: AppCardProps) {
  return (
    <Link
      to={`/workspace/${platform}/${udid}/app/${app.identifier}`}
      title={`${app.name}\n${app.identifier}`}
      className="min-w-0 select-none rounded-lg px-3 py-4 outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring/50"
    >
      <div className="relative mx-auto mb-3 h-16 w-16">
        <img
          src={`/api/device/${udid}/icon/${app.identifier}`}
          alt=""
          loading="lazy"
          className="h-16 w-16 rounded-2xl object-contain"
          onError={(e) => {
            e.currentTarget.src =
              "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='48' height='48'%3E%3Crect width='48' height='48' fill='%23ddd'/%3E%3C/svg%3E";
          }}
        />
        {app.pid !== 0 && (
          <Badge
            className="absolute -right-1 -top-1 bg-green-500 px-1 py-0 text-xs"
            variant="default"
          >
            {app.pid}
          </Badge>
        )}
      </div>
      <div className="space-y-1 text-center">
        <p className="line-clamp-2 h-9 break-words text-sm font-medium leading-tight dark:text-foreground">
          {app.name}
        </p>
        <p className="truncate text-xs text-muted-foreground">
          {app.identifier}
        </p>
      </div>
    </Link>
  );
}

export function AppsView() {
  const { udid } = useParams();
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

  if (loading) {
    return (
      <div className="p-6">
        <div className="grid grid-cols-[repeat(auto-fill,minmax(9rem,1fr))] gap-4">
          {Array.from({ length: 16 }).map((_, i) => (
            <AppCardSkeleton key={i} />
          ))}
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 flex items-center justify-center h-full">
        <Alert variant="destructive" className="max-w-md w-full">
          <AlertCircleIcon />
          <AlertTitle>{t("error")}</AlertTitle>
          <AlertDescription>
            <p>{error.message}</p>
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  return (
    <div className="p-6">
      <div className="grid grid-cols-[repeat(auto-fill,minmax(9rem,1fr))] gap-4">
        {filteredApps.map((app) => (
          <AppCard
            key={app.identifier}
            app={app}
            udid={udid!}
            platform={platform}
          />
        ))}
      </div>

      {filteredApps.length === 0 && (
        <p className="text-center text-muted-foreground py-8">
          {searchQuery ? t("no_apps_matching_search") : t("no_apps_found")}
        </p>
      )}
    </div>
  );
}
