import { useTranslation } from "react-i18next";
import { Spinner } from "@/components/ui/spinner";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

export function Loading({ className, label }: { className?: string; label?: string }) {
  const { t } = useTranslation();
  return <div role="status" className={cn("flex items-center justify-center gap-2 p-4 text-xs text-muted-foreground", className)}>
    <Spinner aria-hidden="true" />{label ?? t("loading")}
  </div>;
}

export function LoadingRows({ rows = 6, className }: { rows?: number; className?: string }) {
  const { t } = useTranslation();
  return <div role="status" aria-label={t("loading")} className={cn("min-w-0 overflow-hidden", className)}>
    <div aria-hidden="true">{Array.from({ length: rows }, (_, index) => <div key={index} className="flex h-9 items-center gap-4 border-b border-border/30 px-3">
      <Skeleton className={cn("h-3 max-w-80", index % 2 ? "w-2/5" : "w-3/5")} /><Skeleton className="ml-auto h-3 w-12 shrink-0" />
    </div>)}</div>
  </div>;
}
