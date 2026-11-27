import { useMemo, useState } from "react";
import Editor from "@/components/shared/CodeEditor";
import { Network, Play, Code2 } from "lucide-react";
import { useDroidQuery, useDroidMutation } from "@/lib/queries";
import { parse, intent, type Component } from "@/lib/component-map";
import { ArchiveGraph } from "@/components/shared/ArchiveGraph";
import { Loading } from "@/components/shared/Loading";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { useTheme } from "@/components/providers/ThemeProvider";
import { useDock } from "@/context/DockContext";

export function DroidComponentMapTab() {
  const { theme } = useTheme();
  const { openSingletonPanel } = useDock();
  const [selected, select] = useState(0);
  const [search, setSearch] = useState("");
  const [draft, setDraft] = useState<{ kind: string; text: string } | null>(null);
  const query = useDroidQuery(["component-map"], async (api) => {
    const results = await Promise.allSettled([api.manifest.xml(), api.activities.list(), api.services.list(), api.receivers.list(), api.provider.list()]);
    const runtime: Component[] = [];
    const issues: string[] = [];
    const names = ["Manifest", "Activities", "Services", "Receivers", "Providers"];
    results.forEach((result, i) => {
      if (result.status === "rejected") issues.push(`${names[i]}: ${String(result.reason)}`);
      else if (i > 0) for (const item of result.value as Component[]) runtime.push({ ...item, kind: ["", "activity", "service", "receiver", "provider"][i] });
    });
    const xml = results[0].status === "fulfilled" ? results[0].value as string : "";
    try { return { ...parse(xml, runtime), issues }; }
    catch (error) { return { ...parse("", runtime), issues: [...issues, String(error)] }; }
  });
  const run = useDroidMutation(async (api, value: { kind: string; text: string }) => {
    const options = intent(value.text);
    if (value.kind === "service") await api.services.start(options);
    else if (value.kind === "receiver") await api.receivers.send(options);
    else await api.activities.start(options);
  });
  const validation = useMemo(() => { if (!draft) return ""; try { intent(draft.text); return ""; } catch (error) { return String(error); } }, [draft]);
  if (query.isPending) return <Loading />;
  if (query.error) return <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>;
  const data = query.data!;
  const entry = data.entries[selected];
  const component = entry?.component;
  const matches = data.entries.map((entry, id) => ({ entry, id })).filter(({ entry }) => `${entry.name} ${entry.kind}`.toLowerCase().includes(search.toLowerCase())).slice(0, 100);
  return <div className="@container flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 items-center gap-2 border-b px-3 text-xs"><Network className="size-4" /><Input aria-label="Find component or entry point" placeholder="Find component, action, permission…" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 max-w-sm text-xs" /><span className="text-muted-foreground">Declared relationships</span><Button variant="ghost" size="xs" className="ml-auto" onClick={() => openSingletonPanel({ id: "droid_manifest_tab", component: "droidManifest", title: "AndroidManifest.xml" })}>Manifest</Button></div>
    {search && <div className="max-h-40 overflow-auto border-b">{matches.map(({ entry, id }) => <button key={id} className="block w-full truncate px-3 py-1 text-left text-xs hover:bg-muted" onClick={() => { select(id); setSearch(""); }}>{entry.name} <span className="text-muted-foreground">{entry.kind}</span></button>)}</div>}
    {data.issues.length > 0 && <div role="alert" className="max-h-20 overflow-auto border-b p-2 text-xs text-amber-600">{data.issues.join("\n")}</div>}
    <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row"><div className="min-h-52 min-w-0 flex-1">{entry ? <ArchiveGraph archive={data.graph} selected={selected} select={select} semantic /> : <p className="p-3 text-xs text-muted-foreground">No components available.</p>}</div>
      {entry && <aside aria-label="Entry point properties" className="max-h-[45%] min-h-24 overflow-auto border-t p-3 text-xs @[1000px]:max-h-none @[1000px]:w-96 @[1000px]:border-l @[1000px]:border-t-0">
        <p className="mb-1 text-muted-foreground">{entry.kind}</p><h2 className="break-all font-mono font-medium">{entry.name}</h2>
        <dl className="mt-3 space-y-2">{Object.entries(entry.details).map(([name, value]) => <div key={name}><dt className="text-muted-foreground">{name}</dt><dd className="break-all font-mono">{value}</dd></div>)}</dl>
        <div className="my-3 flex flex-wrap gap-1">{component && <Button size="xs" variant="ghost" onClick={() => openSingletonPanel({ id: `java-class-${component.name}`, component: "javaClassDetail", title: component.name.split(".").at(-1)!, params: { className: component.name } })}><Code2 />Class</Button>}
          {component && component.kind !== "provider" && <Button size="xs" variant="secondary" onClick={() => { run.reset(); setDraft({ kind: component.kind, text: JSON.stringify({ component: component.name, ...(entry.action ? { action: entry.action, categories: entry.categories } : {}) }, null, 2) }); }}>Prepare intent</Button>}
          {component?.kind === "provider" && <Button size="xs" variant="secondary" onClick={() => openSingletonPanel({ id: "droid_providers_tab", component: "droidProviders", title: "Content Providers" })}>Provider queries</Button>}
        </div>
        {data.graph.nodes[selected].fields.map((field, i) => <button key={i} className="flex w-full items-center gap-2 border-t py-2 text-left hover:text-primary" onClick={() => select(field.target!)}><span className="text-muted-foreground">{field.name}</span><span className="min-w-0 truncate">{data.entries[field.target!].name}</span></button>)}
      </aside>}
    </div>
    <Dialog open={!!draft} onOpenChange={(open) => { if (!open && !run.isPending) setDraft(null); }}><DialogContent className="sm:max-w-2xl"><DialogTitle>Intent</DialogTitle><DialogDescription>Runs as the attached app. Success does not establish external accessibility.</DialogDescription>
      {draft && <div className="h-64 overflow-hidden rounded border"><Editor loading={<Loading />} language="json" value={draft.text} onChange={(text) => setDraft({ ...draft, text: text ?? "" })} theme={theme === "dark" ? "vs-dark" : "light"} height="100%" options={{ accessibilitySupport: "on", ariaLabel: "Intent JSON", minimap: { enabled: false }, fontSize: 12, automaticLayout: true, scrollBeyondLastLine: false }} /></div>}
      {(validation || run.error) && <p role="alert" className="text-xs text-destructive">{validation || run.error?.message}</p>}{run.isSuccess && <p role="status" className="text-xs">Intent dispatched.</p>}
      <Button className="justify-self-start" size="sm" disabled={!draft || !!validation || run.isPending} onClick={() => draft && run.mutate(draft)}><Play />{run.isPending ? "Dispatching" : "Dispatch intent"}</Button>
    </DialogContent></Dialog>
  </div>;
}
