import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowLeft, ArrowRight, Search, Network, List, PanelLeft } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useList } from "@/lib/use-list";
import { ArchiveGraph } from "./ArchiveGraph";
import { ArchiveBehaviors } from "./ArchiveBehaviors";
import type { Archive, Field, Node } from "@/lib/keyed-archive";

function Fields({ rows, archive, open }: { rows: Field[]; archive: Archive; open: (id: number) => void }) {
  const [page, setPage] = useState(0);
  const start = page * 200;
  return <>
    <table className="w-full table-fixed border-collapse text-xs"><colgroup><col className="w-[min(40%,22rem)]" /><col /></colgroup>
      <thead><tr className="border-b text-left text-[11px] text-muted-foreground"><th className="px-3 py-2 font-normal">Attribute</th><th className="px-3 py-2 font-normal">Value / Reference</th></tr></thead>
      <tbody>{rows.slice(start, start + 200).map((field, index) => <tr key={start + index} className="border-b border-border/30 align-top">
        <td className="break-all px-3 py-2 font-mono text-muted-foreground">{field.name || "Value"}</td>
        <td className="break-all px-3 py-2 font-mono">{field.target !== undefined ? <button type="button" aria-label={`Open object #${field.target}`} className="inline-flex max-w-full items-start gap-1 text-left text-primary hover:underline" onClick={() => open(field.target!)}><ArrowRight className="mt-0.5 size-3 shrink-0" /><span>#{field.target} / {archive.nodes[field.target].type}{field.cycle && <span className="ml-2 text-muted-foreground">cycle</span>}</span></button> : <span className={field.invalid ? "text-destructive" : ""}>{field.value}</span>}</td>
      </tr>)}</tbody>
    </table>
    {rows.length > 200 && <div className="flex items-center gap-2 px-3 py-1 text-xs"><Button variant="ghost" size="icon-xs" aria-label="Previous attributes" disabled={page === 0} onClick={() => setPage(page - 1)}><ArrowLeft /></Button><span>{start + 1}–{Math.min(start + 200, rows.length)} / {rows.length}</span><Button variant="ghost" size="icon-xs" aria-label="Next attributes" disabled={start + 200 >= rows.length} onClick={() => setPage(page + 1)}><ArrowRight /></Button></div>}
  </>;
}

function Detail({ node, archive, open }: { node: Node; archive: Archive; open: (id: number) => void }) {
  const [page, setPage] = useState(0);
  return <>
    <p className="break-all border-b px-3 py-2 font-mono text-xs text-muted-foreground">{node.summary}</p>
    {node.contents && <section aria-label="Decoded contents"><h3 className="border-b px-3 py-2 text-xs font-medium">Contents</h3><Fields rows={node.contents} archive={archive} open={open} /></section>}
    <h3 className="border-b px-3 py-2 text-xs font-medium">Attributes</h3>
    <Fields rows={node.fields} archive={archive} open={open} />
    {node.incoming.length > 0 && <section aria-label="Referenced by" className="border-t p-3">
      <div className="mb-2 flex items-center gap-2 text-xs text-muted-foreground"><h3>Referenced by / {node.incoming.length}</h3>{node.incoming.length > 100 && <><Button variant="ghost" size="icon-xs" aria-label="Previous references" disabled={!page} onClick={() => setPage(page - 1)}><ArrowLeft /></Button><Button variant="ghost" size="icon-xs" aria-label="Next references" disabled={(page + 1) * 100 >= node.incoming.length} onClick={() => setPage(page + 1)}><ArrowRight /></Button></>}</div>
      <div className="flex flex-wrap gap-1">{node.incoming.slice(page * 100, (page + 1) * 100).map((id) => <Button key={id} size="xs" variant="ghost" title={archive.nodes[id].type} onClick={() => open(id)}>#{id} <ArrowRight className="size-3" /></Button>)}</div>
    </section>}
  </>;
}

export function ArchiveView({ archive, focus, showBehaviors = true }: { archive: Archive; focus?: { id: number; revision: number }; showBehaviors?: boolean }) {
  const [search, setSearch] = useState("");
  const [graph, setGraph] = useState(true);
  const [list, setList] = useState(false);
  const first = archive.roots.find((root) => root.target !== undefined)?.target ?? 0;
  const [history, setHistory] = useState({ source: archive, ids: [first], cursor: 0 });
  if (history.source !== archive) setHistory({ source: archive, ids: [first], cursor: 0 });
  useEffect(() => {
    if (!focus || !archive.nodes[focus.id]) return;
    setHistory((old) => ({ source: archive, ids: [...old.ids.slice(0, old.cursor + 1), focus.id].slice(-256), cursor: Math.min(old.cursor + 1, 255) }));
  }, [focus, archive]);
  const id = history.ids[history.cursor];
  const node = archive.nodes[id];
  const scroll = useRef<HTMLDivElement>(null);
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return archive.nodes.filter((node) => `${node.id} ${node.type} ${node.summary}`.toLowerCase().includes(query));
  }, [archive, search]);
  const rows = useVirtualizer({ count: filtered.length, getScrollElement: () => scroll.current, estimateSize: () => 44, overscan: 6 });
  const keys = useList(scroll, { count: filtered.length, scroll: (index) => rows.scrollToIndex(index) });
  const open = (next: number) => {
    if (next === id || !archive.nodes[next]) return;
    setHistory((old) => { const ids = [...old.ids.slice(0, old.cursor + 1), next].slice(-256); return { source: archive, ids, cursor: ids.length - 1 }; });
  };
  return <div className="@container flex h-full min-h-0 flex-col">
    {archive.issues.length > 0 && <div role="alert" className="max-h-28 shrink-0 overflow-auto border-b px-3 py-2 text-xs text-amber-600 dark:text-amber-400">{archive.issues.map((issue, index) => <p key={index}>{issue}</p>)}</div>}
    <div className="flex min-h-0 flex-1 flex-col @[640px]:flex-row">
      {list && <aside aria-label="Archive objects" className="flex min-h-28 max-h-[35%] shrink-0 flex-col border-b @[640px]:max-h-none @[640px]:w-48 @[640px]:border-r @[640px]:border-b-0">
        <div className="relative shrink-0 border-b p-2"><Search className="pointer-events-none absolute left-4 top-4 size-3.5 text-muted-foreground" /><Input data-search aria-label="Search archive objects" placeholder="Object, class, value" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-7 text-xs" /></div>
        <div ref={scroll} {...keys} className="min-h-0 flex-1 overflow-auto">{filtered.length ? <div style={{ position: "relative", height: rows.getTotalSize() }}>{rows.getVirtualItems().map((row) => { const item = filtered[row.index]; return <button key={item.id} type="button" data-nav-index={row.index} aria-label={`Object #${item.id} ${item.type}`} aria-pressed={item.id === id} onClick={() => open(item.id)} className="absolute inset-x-0 flex flex-col justify-center border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 aria-pressed:bg-accent" style={{ height: row.size, transform: `translateY(${row.start}px)` }}><span className="w-full truncate"><span className="mr-2 font-mono text-muted-foreground">#{item.id}</span>{item.type}</span><span className="w-full truncate text-[11px] text-muted-foreground">{item.summary}</span></button>; })}</div> : <p className="p-3 text-xs text-muted-foreground">No matching objects</p>}</div>
      </aside>}
      <section aria-label="Archive object" className="flex min-h-0 min-w-0 flex-1 flex-col">
        <div className="flex min-h-9 shrink-0 items-center gap-1 border-b px-2"><Button variant="ghost" size="icon-xs" aria-label="Object list" title="Object list" aria-pressed={list} onClick={() => setList(!list)}><PanelLeft /></Button><Button variant="ghost" size="icon-xs" aria-label="Previous object" disabled={!history.cursor} onClick={() => setHistory((old) => ({ ...old, cursor: old.cursor - 1 }))}><ArrowLeft /></Button><Button variant="ghost" size="icon-xs" aria-label="Next object" disabled={history.cursor >= history.ids.length - 1} onClick={() => setHistory((old) => ({ ...old, cursor: old.cursor + 1 }))}><ArrowRight /></Button><h2 className="ml-1 truncate text-xs font-medium" title={node?.type}>{node ? `#${node.id} / ${node.type}` : "No objects"}</h2><span className="ml-auto" />{showBehaviors && <ArchiveBehaviors sources={[{ archive }]} select={(_, next) => open(next)} />}<Button variant="ghost" size="icon-xs" aria-label="Graph view" aria-pressed={graph} onClick={() => setGraph(true)}><Network /></Button><Button variant="ghost" size="icon-xs" aria-label="Object attributes view" aria-pressed={!graph} onClick={() => setGraph(false)}><List /></Button></div>
        <div className="flex min-h-0 flex-1 flex-col @[1100px]:flex-row">
          <div className={graph ? "min-h-48 min-w-0 flex-1" : "hidden"}><ArchiveGraph archive={archive} selected={id} select={open} /></div>
          <div aria-label="Object properties" role="region" className={graph ? "max-h-[40%] min-h-24 shrink-0 overflow-auto border-t @[1100px]:max-h-none @[1100px]:w-[clamp(20rem,28%,28rem)] @[1100px]:border-t-0 @[1100px]:border-l" : "min-h-0 flex-1 overflow-auto"}>{node && <Detail key={node.id} node={node} archive={archive} open={open} />}</div>
        </div>
      </section>
    </div>
    <footer className="flex min-h-8 shrink-0 flex-wrap items-center gap-x-3 border-t px-3 text-[11px] text-muted-foreground"><span>{archive.nodes.length} objects / {archive.edges} references / cycle links: {archive.cycles}</span>{archive.roots.slice(0, 32).map((root, index) => root.target !== undefined ? <button type="button" key={index} className="inline-flex items-center gap-1 hover:text-foreground hover:underline" onClick={() => open(root.target!)}>{root.name}<ArrowRight className="size-3" />#{root.target}</button> : <span key={index} className={root.invalid ? "text-destructive" : ""}>{root.name}: {root.value}</span>)}</footer>
  </div>;
}
