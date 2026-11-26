import { useMemo, useState } from "react";
import { Anchor, Code2, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { useFruityQuery, useFruityMutation } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { control, type ViewProps } from "@/lib/workspace";
import { Button } from "@/components/ui/button";
import { Loading } from "@/components/shared/Loading";
import { ArchiveGraph } from "@/components/shared/ArchiveGraph";
import type { Archive, Node } from "@/lib/keyed-archive";
import type { Handler } from "@agent/fruity/modules/ui";

export function UIEventsTab({ params }: ViewProps<{ id: string }>) {
  const { openFilePanel } = useDock();
  const [selected, select] = useState(0);
  const query = useFruityQuery(["ui-handlers", params.id], (api) => api.ui.handlers(params.id), { retry: false });
  const hook = useFruityMutation(async (api, handler: Handler) => {
    await api.objc.swizzle(handler.target!, handler.method!);
    window.dispatchEvent(new Event("hooks:refresh"));
    control("hooks");
  }, { onError: (error) => toast.error(error.message) });
  const model = useMemo(() => {
    const nodes: Node[] = [{ id: 0, type: query.data?.view ?? "View", summary: "Registered UI events", fields: [], incoming: [] }];
    const handlers = new Map<number, Handler>();
    const events = new Map<string, number>();
    for (const item of query.data?.items ?? []) {
      let event = events.get(item.event);
      if (event === undefined) { event = nodes.length; events.set(item.event, event); nodes.push({ id: event, type: item.event, summary: "Event", fields: [], incoming: [0] }); nodes[0].fields.push({ name: "registers", value: "", target: event }); }
      const id = nodes.length;
      nodes.push({ id, type: item.method ?? item.target ?? "UIAction", summary: item.target ?? item.note ?? "Unresolved target", fields: [], incoming: [event] });
      nodes[event].fields.push({ name: "handler", value: "", target: id });
      handlers.set(id, item);
    }
    return { graph: { nodes, edges: nodes.length - 1, roots: [], cycles: 0, issues: [] } satisfies Archive, handlers };
  }, [query.data]);
  if (query.isPending) return <Loading />;
  const handler = model.handlers.get(selected);
  return <div className="@container flex h-full min-h-0 flex-col">
    <div className="flex min-h-9 items-center gap-3 border-b px-3 text-xs"><span>{query.data?.items.length ?? 0} registrations</span><span className="text-muted-foreground">{query.data && new Date(query.data.capturedAt).toLocaleTimeString()}</span><Button size="icon-xs" variant="ghost" aria-label="Refresh UI handlers" title="Refresh handlers" disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} /></Button></div>
    {query.error && <p role="alert" className="border-b p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.truncated && <p className="p-2 text-xs text-muted-foreground">Registration limit reached; this view is partial.</p>}
    {query.data?.issues.map((issue, i) => <p key={i} role="alert" className="p-2 text-xs text-destructive">{issue}</p>)}
    <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row"><div className="min-h-52 min-w-0 flex-1"><ArchiveGraph archive={model.graph} selected={selected} select={select} semantic /></div>
      <aside aria-label="UI handler properties" className="max-h-[40%] overflow-auto border-t p-3 text-xs @[1000px]:max-h-none @[1000px]:w-80 @[1000px]:border-l @[1000px]:border-t-0">
        <h2 className="break-all font-mono font-medium">{model.graph.nodes[selected]?.type}</h2>
        {handler && <><p className="my-2 text-muted-foreground">{handler.event}</p><p className="break-all font-mono">{handler.target}</p><p className="my-2 break-all font-mono text-muted-foreground">{handler.module}</p>{handler.note && <p className="my-2 text-muted-foreground">{handler.note}</p>}
          <div className="flex flex-wrap gap-1">{handler.target && <Button size="xs" variant="ghost" onClick={() => openFilePanel({ id: `class_${handler.target}`, component: "classDetail", title: handler.target!, params: { className: handler.target } })}><Code2 />Class</Button>}
          {handler.address && <Button size="xs" variant="ghost" onClick={() => openFilePanel({ id: `disassembly_${handler.address}`, component: "disassembly", title: handler.method!, params: { address: handler.address, name: handler.method } })}>Disassembly</Button>}
          {handler.address && handler.target && handler.method && <Button size="xs" variant="secondary" disabled={hook.isPending || !!query.error} onClick={() => hook.mutate(handler)} title="Hook this class method across all instances"><Anchor />Hook method</Button>}</div>
        </>}
        {model.graph.nodes[selected]?.fields.map((field, i) => <button key={i} className="mt-2 block w-full border-t py-2 text-left hover:text-primary" onClick={() => select(field.target!)}>{model.graph.nodes[field.target!].type}</button>)}
        {!query.data?.items.length && !query.error && <p className="mt-2 text-muted-foreground">No UIControl actions or gesture recognizers found on this view. SwiftUI and framework event routing may not appear here.</p>}
      </aside>
    </div>
  </div>;
}
