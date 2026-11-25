import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { useSession, Status } from "@/context/SessionContext";
import { useRuntimes } from "@/context/RuntimeContext";
import { useDock } from "@/context/DockContext";
import { usePlatformQuery } from "@/lib/queries";
import { endpoint, matches, sameTarget } from "@/lib/analysis/findings";
import { sessionPath } from "@/lib/analysis/source";
import type { File, Location } from "@/lib/analysis/types";
import type { EvidenceSource } from "@/components/shared/EvidenceSource";

interface Request { id: string; url: string; method: string; statusCode?: number; startTime: number }

export function RuntimeEvidence(props: { file: File; value: string; location: Location }) {
  const [open, setOpen] = useState(false);
  return <section className="border-t text-xs" aria-label="Runtime evidence">
    <div className="flex items-center gap-2 px-3 py-2"><span className="text-muted-foreground">Runtime & traffic</span><Button size="sm" variant="ghost" onClick={() => setOpen(!open)}>{open ? "Hide matches" : "Find matches"}</Button></div>
    {open && <Matches {...props} />}
  </section>;
}

function Matches({ file, value, location }: { file: File; value: string; location: Location }) {
  const session = useSession();
  const runtimes = useRuntimes();
  const { openFilePanel } = useDock();
  const target = file.source.session;
  const connected = !!target && sameTarget(target, session) && session.status === Status.Ready;
  const source: EvidenceSource = { fileId: file.id, name: file.name, location };
  const key = endpoint(value);
  const kind = target?.platform === "droid" ? "http" : "nsurl";
  const history = useQuery<{ requests: Request[]; total: number }>({
    queryKey: ["evidence-traffic", target?.device, target?.identifier, kind],
    queryFn: async ({ signal }) => {
      const response = await fetch(`/api/history/${kind}/${encodeURIComponent(target!.device)}/${encodeURIComponent(target!.identifier!)}?limit=5000`, { signal });
      if (!response.ok) throw new Error(`Traffic history failed (${response.status})`);
      return response.json();
    },
    enabled: !!key && !!target?.identifier,
    refetchInterval: connected ? 5000 : false,
  });
  const rn = usePlatformQuery(["rnEvidence"], async (api) => {
    const instances = await api.rn.list();
    const results = await Promise.allSettled(instances.map(async (instance) => ({ instance, details: await api.rn.inspect(instance.handle, instance.arch) })));
    return { instances: results.flatMap((result) => result.status === "fulfilled" ? [result.value] : []), errors: results.flatMap((result) => result.status === "rejected" ? [String(result.reason)] : []) };
  }, { enabled: connected && !key && runtimes.reactNative });
  const flutter = usePlatformQuery(["flutterInspect"], (api) => api.flutter.inspect(), { enabled: connected && !key && runtimes.flutter });
  const modules = rn.data?.instances.flatMap(({ instance, details }) => details.modules.filter((module) => module.name === value || module.className === value).map((module) => ({ instance, module }))) ?? [];
  const channels = flutter.data?.channels.filter((channel) => channel.name === value) ?? [];
  const requests = history.data?.requests.filter((request) => matches(value, request.url)) ?? [];
  const traffic = (request?: Request) => openFilePanel({ id: `evidence:${file.id}:${location.item}:${request?.id ?? "traffic"}`, component: kind === "http" ? "droidHttp" : "nsurl", title: request ? `${request.method} · ${new URL(request.url).pathname}` : "Endpoint traffic", params: { endpoint: value, requestId: request?.id, source } });
  return <div className="space-y-3 px-3 pb-3">
    {!target ? <p className="text-muted-foreground">This file has no target provenance. Fetch it from a session to compare runtime evidence.</p> : <>
      <div className="flex flex-wrap items-center gap-2 text-muted-foreground"><span>{target.label} · snapshot PID {target.pid}</span>{!connected && <Link className="underline" to={sessionPath(target)}>Open source target</Link>}</div>
      {[history.error, rn.error, flutter.error].filter(Boolean).map((error, i) => <p key={i} role="alert" className="text-destructive">{error!.message}</p>)}
      {rn.data?.errors.map((error, i) => <p role="alert" key={i}>{error}</p>)}
      {(rn.isFetching || flutter.isFetching || history.isFetching) && <p role="status" className="text-muted-foreground">Checking evidence…</p>}
      {modules.map(({ instance, module }) => <div className="flex flex-wrap items-center gap-2" key={`${instance.handle}:${module.className}`}><Button size="sm" variant="outline" onClick={() => openFilePanel({ id: `evidence-rn:${file.id}:${instance.handle}:${module.className}`, component: "reactNative", title: module.name, params: { ...instance, module: module.className, source } })}>{module.name}</Button><span className="text-muted-foreground">Native module name match · {module.initialized === null ? "initialization unknown" : module.initialized ? "initialized" : "not initialized"}</span></div>)}
      {channels.map((channel) => <div className="flex flex-wrap items-center gap-2" key={channel.id}><Button size="sm" variant="outline" onClick={() => openFilePanel({ id: `evidence-flutter:${file.id}:${channel.name}`, component: "flutterChannels", title: `Traffic · ${channel.name}`, params: { channel: channel.name, source } })}>{channel.name}</Button><span className="text-muted-foreground">Registered {channel.type} channel · exact name match</span></div>)}
      {connected && !key && !rn.isFetching && !flutter.isFetching && !modules.length && !channels.length && <p className="text-muted-foreground">No exact native-module or Flutter-channel name match.</p>}
      {key && <>
        <div className="flex flex-wrap items-center gap-2"><span>{requests.length} endpoint matches</span>{connected && <Button size="sm" variant="outline" onClick={() => traffic()}>Open traffic</Button>}<Button size="sm" variant="ghost" disabled={history.isFetching} onClick={() => void history.refetch()}>Refresh evidence</Button></div>
        <p className="text-muted-foreground">Same origin and path; query and fragment ignored. This does not establish which function made the request. Latest {history.data?.requests.length ?? 0} of {history.data?.total ?? 0} stored requests, across captures.</p>
        {requests.length > 100 && <p className="text-muted-foreground">Showing 100 matches. Open traffic to inspect all loaded matches.</p>}<div className="max-h-64 overflow-auto">{requests.slice(0, 100).map((request) => <button key={request.id} type="button" disabled={!connected} className="flex w-full min-w-0 items-center gap-3 border-b border-border/40 py-2 text-left disabled:opacity-60 hover:bg-muted/40" onClick={() => traffic(request)}><span className="shrink-0 font-mono">{request.method} {request.statusCode ?? "—"}</span><span className="min-w-0 flex-1 truncate font-mono" title={request.url}>{request.url}</span><time className="shrink-0 text-muted-foreground">{new Date(request.startTime).toLocaleTimeString()}</time></button>)}</div>
      </>}
    </>}
  </div>;
}
