import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Issues } from "@/components/shared/RuntimeInspector";
import { usePlatformQuery } from "@/lib/queries";

function formatBytes(s: string): string {
  const n = Number(s);
  if (Number.isNaN(n) || n === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log2(n) / 10), units.length - 1);
  return `${(n / 2 ** (i * 10)).toFixed(1)} ${units[i]}`;
}

export function Il2CppRuntimeTab() {
  const { data: info, isLoading, refetch, error } = usePlatformQuery(
    ["il2cpp", "info"],
    (api) => api.il2cpp.info(),
  );

  if (isLoading) {
    return (
      <div className="p-3 space-y-2">
        {Array.from({ length: 8 }).map((_, i) => (
          <Skeleton key={i} className="h-5 w-3/4" />
        ))}
      </div>
    );
  }

  if (!info) {
    return (
      <div className="p-3"><Issues error={error} /><Button variant="ghost" size="sm" onClick={() => refetch()}>Retry</Button></div>
    );
  }

  return (
    <div className="grid max-w-5xl grid-cols-[repeat(auto-fit,minmax(min(100%,20rem),1fr))] gap-6 p-4"><Issues error={error} />
      <Section title="Application">
        <InfoRow label="Unity" value={info.unityVersion} />
        <InfoRow label="Module" value={info.moduleName} />
        <InfoRow label="Base" value={info.moduleBase} />
        <InfoRow label="Identifier" value={info.appIdentifier} />
        <InfoRow label="Version" value={info.appVersion} />
        <InfoRow label="Data Path" value={info.appDataPath ?? "N/A"} />
        <InfoRow label="Assemblies" value={String(info.assemblyCount)} />
      </Section>

      <Section
        title="Garbage Collector"
        action={
          <Button
            variant="ghost"
            size="sm"
            className="h-6 w-6" aria-label="Refresh runtime"
            onClick={() =>
              refetch()
            }
          >
            <RefreshCw className="h-3 w-3" />
          </Button>
        }
      >
        <InfoRow label="Heap" value={formatBytes(info.gc.heapSize)} />
        <InfoRow label="Used" value={formatBytes(info.gc.usedHeapSize)} />
        <InfoRow label="Enabled" value={info.gc.isEnabled ? "Yes" : "No"} />
        <InfoRow
          label="Incremental"
          value={info.gc.isIncremental ? "Yes" : "No"}
        />
      </Section>
    </div>
  );
}

export function Il2CppThreadsTab() {
  const { data: threads = [], isLoading, refetch, error } = usePlatformQuery(
    ["il2cpp", "threads"],
    (api) => api.il2cpp.threads(),
  );

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full gap-2 text-muted-foreground">
        <Spinner />
      </div>
    );
  }

  return (
    <div><Issues error={error} />
      <div className="flex h-9 items-center border-b px-3">
        <span className="text-xs text-muted-foreground flex-1">
          {threads.length} managed thread{threads.length !== 1 ? "s" : ""}
        </span>
        <Button
          variant="ghost"
          size="sm"
          className="h-6 w-6" aria-label="Refresh managed threads"
          onClick={() =>
            refetch()
          }
        >
          <RefreshCw className="h-3 w-3" />
        </Button>
      </div>
      {threads.length === 0 && !error ? (
        <div className="flex items-center justify-center h-32 text-muted-foreground text-sm">
          No managed threads
        </div>
      ) : (
        <table className="w-full text-xs">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-1.5 text-left font-medium">ID</th>
              <th className="px-4 py-1.5 text-left font-medium">Managed</th>
              <th className="px-4 py-1.5 text-left font-medium">Type</th>
            </tr>
          </thead>
          <tbody>
            {threads.map((t) => (
              <tr
                key={t.id}
                className="border-t border-border hover:bg-accent/30"
              >
                <td className="px-4 py-1.5 font-mono">{t.id}</td>
                <td className="px-4 py-1.5 font-mono">{t.managedId}</td>
                <td className="px-4 py-1.5">
                  {t.isFinalizer ? "Finalizer" : "User"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Section({
  title,
  action,
  children,
}: {
  title: string;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2">
        <h3 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">
          {title}
        </h3>
        {action}
      </div>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center gap-3 py-0.5">
      <span className="text-xs text-muted-foreground w-24 shrink-0">
        {label}
      </span>
      <span className="min-w-0 break-all text-xs font-mono">{value}</span>
    </div>
  );
}
