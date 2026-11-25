import { skipToken, useQuery } from "@tanstack/react-query";
import { Navigate } from "react-router";
import { useTranslation } from "react-i18next";
import { MonitorSmartphone } from "lucide-react";
import { useTitle } from "../layout/Shell";

export function DefaultMessage() {
  const { t } = useTranslation();
  const { data, isFetching } = useQuery<{ id: string }[]>({ queryKey: ["devices"], queryFn: skipToken });
  useTitle(t("file_targets"));
  if (data?.length) return <Navigate to={`/list/${encodeURIComponent(data[0].id)}/apps`} replace />;
  return <div className="flex h-full items-center justify-center gap-2 text-sm text-muted-foreground"><MonitorSmartphone className="h-4 w-4" />{t(isFetching ? "loading" : "no_devices_found")}</div>;
}
