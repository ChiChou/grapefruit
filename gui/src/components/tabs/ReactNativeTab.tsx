import { SourceLink, type EvidenceSource } from "@/components/shared/EvidenceSource";
import type { RNInstance } from "@agent/common/hermes";
import type { ViewProps } from "@/lib/workspace";
import { useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { ReactInspector } from "@/components/shared/RuntimeInspector";
import ConsoleRepl from "@/components/shared/ConsoleRepl";

type Params = Partial<RNInstance> & { module?: string; source?: EvidenceSource };
export function ReactNativeTab({ params }: ViewProps<Params>) {
  const fallback = usePlatformQuery(["rnList"], (api) => api.rn.list(), { enabled: !params.handle });
  const instance = params.handle && params.arch ? params as RNInstance : fallback.data?.[0];
  return instance ? <div className="flex h-full min-h-0 flex-col">{params.source && <div className="shrink-0 border-b px-2"><SourceLink source={params.source} /></div>}<div className="min-h-0 flex-1"><ReactInspector instance={instance} module={params.module} /></div></div> : <p className="p-3 text-xs text-muted-foreground">{fallback.error?.message ?? "No runtime instance"}</p>;
}
export function ReactNativeConsoleTab({ params }: ViewProps<Params>) {
  const { platform, fruity, droid } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const evaluate = async (input: string) => {
    if (!api || !params.handle || !params.arch) throw new Error("No instance selected");
    const raw = await api.rn.inject(params.handle, params.arch, input);
    if (raw === undefined || raw === "undefined") return undefined;
    const value = JSON.parse(raw);
    if (value && typeof value === "object" && typeof value.error === "string") throw new Error(value.error);
    return value;
  };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex h-9 shrink-0 items-center gap-3 border-b px-3 text-xs text-muted-foreground"><span>{params.className}</span><span className="font-mono">{params.handle}</span><span>{params.arch}</span></div>
    <div className="min-h-0 flex-1"><ConsoleRepl onEvaluate={evaluate} placeholder="JavaScript expression" /></div>
  </div>;
}
