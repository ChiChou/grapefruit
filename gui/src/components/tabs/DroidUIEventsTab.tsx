import { useMemo, useState } from "react";
import { Code2, RefreshCw } from "lucide-react";
import { useDroidQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { useRepl } from "@/context/useRepl";
import { java } from "@/lib/codegen/hookjs";
import type { Archive, Node } from "@/lib/keyed-archive";
import { ArchiveGraph } from "@/components/shared/ArchiveGraph";
import { Loading } from "@/components/shared/Loading";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export function DroidUIEventsTab() {
  const [selected, select] = useState(0), [search, setSearch] = useState("");
  const { openFilePanel } = useDock(), { appendCode } = useRepl();
  const query = useDroidQuery(["ui-snapshot"], (api) => api.ui.snapshot());
  const view = query.data?.views[selected];
  const handlers = useDroidQuery(["ui-handlers", view?.id ?? ""], (api) => api.ui.handlers(view!.id), { enabled: !!view, retry: false });
  const graph = useMemo<Archive>(() => {
    const nodes: Node[] = (query.data?.views ?? []).map((view, id) => ({ id, type: view.name.split(".").at(-1)!, summary: view.resource ?? view.text ?? "", fields: [], incoming: view.parent === undefined ? [] : [view.parent] }));
    for (const [i, view] of (query.data?.views ?? []).entries()) if (view.parent !== undefined) nodes[view.parent].fields.push({ name: "child", value: "", target: i });
    return { nodes, edges: nodes.reduce((sum, node) => sum + node.fields.length, 0), roots: [], cycles: 0, issues: [] };
  }, [query.data]);
  function openClass(name: string) { openFilePanel({ id: `java-class-${name}`, component: "javaClassDetail", title: name.split(".").at(-1)!, params: { className: name } }); }
  if (query.isPending) return <Loading />;
  return <div className="@container flex h-full min-h-0 flex-col">
    <div className="flex h-10 shrink-0 items-center gap-2 border-b px-3 text-xs"><Input aria-label="Find UI view" placeholder="Class, resource, text…" className="h-7 max-w-xs text-xs" value={search} onChange={(event) => setSearch(event.target.value)} /><span className="text-muted-foreground">{query.data?.views.length ?? 0} views · {query.data && new Date(query.data.capturedAt).toLocaleTimeString()}</span><Button variant="ghost" size="icon-xs" aria-label="Refresh UI hierarchy" disabled={query.isFetching} onClick={() => { select(0); void query.refetch(); }}><RefreshCw className={query.isFetching ? "animate-spin" : ""} /></Button></div>
    {search && <div className="max-h-40 overflow-auto border-b">{query.data?.views.map((item, id) => ({ item, id })).filter(({ item }) => `${item.name} ${item.resource} ${item.text}`.toLowerCase().includes(search.toLowerCase())).slice(0, 100).map(({ item, id }) => <button key={item.id} onClick={() => { select(id); setSearch(""); }} className="block w-full truncate px-3 py-1 text-left text-xs hover:bg-muted">{item.resource ?? item.name} {item.text}</button>)}</div>}
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.issues.map((issue, i) => <p role="alert" key={i} className="p-2 text-xs text-destructive">{issue}</p>)}
    {query.data?.truncated && <p className="p-2 text-xs text-muted-foreground">Partial hierarchy: the view, depth, or 200 ms collection limit was reached.</p>}
    <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row"><div className="min-h-48 min-w-0 flex-1">{graph.nodes.length ? <ArchiveGraph key={query.data?.capturedAt} archive={graph} selected={selected} select={select} semantic /> : <p className="p-3 text-xs text-muted-foreground">No attached activity views.</p>}</div>
    {view && <aside aria-label="Android UI handlers" className="max-h-[45%] overflow-auto border-t p-3 text-xs @[1000px]:max-h-none @[1000px]:w-80 @[1000px]:border-l @[1000px]:border-t-0"><h2 className="break-all font-mono">{view.name}</h2><p className="mt-2 break-all font-mono text-muted-foreground">{view.resource}</p><p className="my-2">{view.text}</p><p className="mb-2 text-muted-foreground">{view.bounds.join(", ")} · {view.visible ? "Visible" : "Hidden"}</p><Button size="xs" variant="ghost" onClick={() => openClass(view.name)}><Code2 />View class</Button>
      <h3 className="mb-2 mt-4 font-medium">Registered listeners</h3>{handlers.isPending && <Loading />}{handlers.error && <p role="alert" className="text-destructive">{handlers.error.message}</p>}{handlers.data?.issues.map((issue, i) => <p key={i} role="alert" className="mb-2 text-destructive">{issue}</p>)}
      {handlers.data?.items.map((handler, i) => <section key={i} className="border-t py-3"><h4>{handler.event}</h4><p className="my-1 break-all font-mono text-muted-foreground">{handler.target}.{handler.method}</p><div className="flex gap-1"><Button size="xs" variant="ghost" onClick={() => openClass(handler.target)}>Class</Button><Button size="xs" variant="secondary" onClick={() => appendCode(java({ type: "java", cls: handler.target, name: handler.method, argumentTypes: handler.argumentTypes, returnType: handler.returnType }))}><Code2 />Generate hook</Button></div></section>)}
      <p className="mt-3 text-muted-foreground">Activity View listeners only. Compose, dialogs, and framework dispatch can have other event paths.</p>
    </aside>}
    </div>
  </div>;
}
