import { SourceLink, type EvidenceSource } from "@/components/shared/EvidenceSource";
import type { RNInstance } from "@agent/common/hermes";
import type { ViewProps } from "@/lib/workspace";
import { useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { ReactInspector } from "@/components/shared/RuntimeInspector";
import { globalNames, once } from "@/lib/javascript";
import ConsoleRepl from "@/components/shared/ConsoleRepl";

type Params = Partial<RNInstance> & { module?: string; source?: EvidenceSource };
export function ReactNativeTab({ params }: ViewProps<Params>) {
  const fallback = usePlatformQuery(["rnList"], (api) => api.rn.list(), { enabled: !params.handle });
  const instance = params.handle && params.arch ? params as RNInstance : fallback.data?.[0];
  return instance ? <ReactInspector instance={instance} module={params.module} actions={<SourceLink source={params.source} />} /> : <p className="p-3 text-xs text-muted-foreground">{fallback.error?.message ?? "No runtime instance"}</p>;
}
export function ReactNativeConsoleTab({ params }: ViewProps<Params>) {
  const { platform, fruity, droid } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const { data: globals } = usePlatformQuery(
    ["rnGlobals", params.handle ?? "", params.arch ?? ""],
    async (api) => {
      const raw = await api.rn.inject(params.handle!, params.arch!, globalNames);
      const names: unknown = JSON.parse(raw);
      return Array.isArray(names) ? names.filter((name): name is string => typeof name === "string") : [];
    },
    { ...once, enabled: !!params.handle && !!params.arch },
  );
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
    <div className="min-h-0 flex-1"><ConsoleRepl globals={globals} onEvaluate={evaluate} placeholder="JavaScript expression" /></div>
  </div>;
}
