import { useMemo, useRef, type ReactNode } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useList } from "@/lib/use-list";
import type { FlutterAnalysis, FlutterSbom, FlutterXrefNode } from "@/lib/flutter-aot";
import type { Location, Section } from "@/lib/analysis/types";
import { address } from "@/lib/analysis/model";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

function Properties({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-2 text-xs">{rows.filter(([, value]) => value !== undefined && value !== null).map(([label, value]) => <div className="contents" key={label}><dt className="text-muted-foreground">{label}</dt><dd className="min-w-0 break-all font-mono">{value}</dd></div>)}</dl>;
}

export function FlutterDetail({ data, section, id, navigate }: { data: FlutterAnalysis; section: Section; id: string; navigate(location: Location): void }) {
  const link = (node: FlutterXrefNode) => {
    const type = data.classes.find((entry) => node.ref !== undefined && entry.ref === node.ref);
    const string = data.strings.find((entry) => node.ref !== undefined && entry.ref === node.ref);
    const location: Location | undefined = type ? { section: "types", item: String(type.ref) } : string ? { section: "strings", item: String(string.ref) } : node.addr !== undefined ? { section: "functions", item: address(node.addr) } : undefined;
    const label = node.name || (node.addr !== undefined ? address(node.addr) : node.ref !== undefined ? address(node.ref) : node.type);
    return location ? <button type="button" className="text-left underline decoration-border underline-offset-4 hover:decoration-current" onClick={() => navigate(location)}>{label}</button> : label;
  };
  if (section === "components") {
    const component = data.sbom.components?.[Number(id)];
    if (!component) return null;
    return <section className="space-y-4 p-4"><h2 className="break-all font-mono text-sm">{component.name}</h2>
      {!data.sbom.complete && <p role="note" className="border-l-2 border-amber-500/50 pl-3 text-xs text-muted-foreground">{data.sbom.note || "Partial component inventory; absence does not prove a dependency is unused."}{data.sbom.omitted ? ` ${data.sbom.omitted} omitted.` : ""}</p>}
      <Properties rows={[["Type", component.type], ["Version", component.version ?? "Unknown"], ["Confidence", component.confidence], ["Occurrences", component.occurrences], ["Evidence", component.evidence], ["Source", component.source]]} />
    </section>;
  }
  if (section === "xrefs") {
    const ref = data.xrefs[Number(id)];
    return ref && <section className="space-y-4 p-4"><h2 className="text-sm">Reference</h2><Properties rows={[["Kind", ref.kind], ["Origin", ref.origin], ["Source", link(ref.src)], ["Source type", ref.src.type], ["Destination", link(ref.dst)], ["Destination type", ref.dst.type]]} /></section>;
  }
  const type = data.classes.find((entry) => String(entry.ref) === id);
  if (!type) return null;
  return <section className="space-y-5 p-4">
    <h2 className="break-all font-mono text-sm">{type.name ?? `class ${type.class_id}`}</h2>
    <Properties rows={[["Library", type.library?.name], ["Superclass", type.super && link({ type: "class", ...type.super })], ["Class ID", type.class_id], ["Instance size", type.layout?.instance_size], ["Reference", address(type.ref)]]} />
    <div><h3 className="mb-2 text-xs text-muted-foreground">Fields / {type.fields?.length ?? 0}</h3><Table><TableHeader><TableRow><TableHead>Name</TableHead><TableHead>Type</TableHead><TableHead>Offset</TableHead></TableRow></TableHeader><TableBody>{type.fields?.map((field, i) => <TableRow key={i}><TableCell className="font-mono">{field.name ?? "—"}</TableCell><TableCell className="font-mono">{field.type ?? "—"}</TableCell><TableCell className="font-mono">{field.offset === undefined ? "—" : address(field.offset)}</TableCell></TableRow>)}</TableBody></Table></div>
    <div><h3 className="mb-2 text-xs text-muted-foreground">Methods / {type.methods?.length ?? 0}</h3><Table><TableHeader><TableRow><TableHead>Method</TableHead><TableHead>Kind</TableHead><TableHead>Entry</TableHead></TableRow></TableHeader><TableBody>{type.methods?.map((method, i) => <TableRow key={i}><TableCell className="whitespace-normal break-all font-mono">{method.entry === undefined ? method.signature ?? method.name ?? "—" : <button type="button" className="text-left underline decoration-border underline-offset-4 hover:decoration-current" onClick={() => navigate({ section: "functions", item: address(method.entry!) })}>{method.signature ?? method.name ?? address(method.entry)}</button>}</TableCell><TableCell>{method.kind ?? "—"}</TableCell><TableCell className="font-mono">{method.entry === undefined ? "—" : address(method.entry)}</TableCell></TableRow>)}</TableBody></Table></div>
    <details className="text-xs"><summary className="cursor-pointer text-muted-foreground">Raw metadata</summary><pre className="mt-2 whitespace-pre-wrap break-all font-mono">{JSON.stringify(type, null, 2)}</pre></details>
  </section>;
}

export function Components({ data, search, navigate }: { data: FlutterSbom; search: string; navigate(location: Location): void }) {
  const root = useRef<HTMLDivElement>(null);
  const items = useMemo(() => (data.components ?? []).map((value, id) => ({ value, id })).filter(({ value }) => Object.values(value).join(" ").toLowerCase().includes(search.toLowerCase())), [data, search]);
  const rows = useVirtualizer({ count: items.length, getScrollElement: () => root.current, estimateSize: () => 32, overscan: 8 });
  const keys = useList(root, { count: items.length, scroll: (index) => rows.scrollToIndex(index) });
  const columns = "minmax(10rem,2fr) 6rem 5rem 5rem 5rem minmax(12rem,3fr) 8rem";
  return <section className="flex h-full min-h-0 flex-col" aria-label="Component inventory">
    <div className="shrink-0 border-b px-3 py-2 text-xs text-muted-foreground">{items.length} components{!data.complete && <span className="ml-3">Partial inventory{data.note ? ` / ${data.note}` : ""}{data.omitted ? ` / ${data.omitted} omitted` : ""}</span>}</div>
    <div ref={root} {...keys} className="min-h-0 flex-1 overflow-auto">
      <div role="table" aria-label="Components" className="min-w-[52rem] text-xs" aria-rowcount={items.length + 1}>
        <div role="row" className="sticky top-0 z-10 grid h-8 items-center border-b bg-background text-muted-foreground" style={{ gridTemplateColumns: columns }}>{["Name", "Type", "Version", "Confidence", "Count", "Evidence", "Source"].map((label) => <span role="columnheader" className="px-3" key={label}>{label}</span>)}</div>
        <div role="rowgroup" style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => {
          const { value, id } = items[row.index];
          return <div role="row" aria-rowindex={row.index + 2} key={id} className="absolute inset-x-0 grid items-center border-b border-border/40 hover:bg-accent/50" style={{ top: row.start, height: row.size, gridTemplateColumns: columns }}>
            <span role="cell" className="min-w-0 px-3"><button data-nav-index={row.index} type="button" className="block w-full truncate text-left font-mono hover:underline" onClick={() => navigate({ section: "components", item: String(id) })}>{value.name}</button></span>
            {[value.type, value.version ?? "—", value.confidence, value.occurrences, value.evidence ?? "—", value.source ?? "—"].map((entry, i) => <span role="cell" key={i} title={String(entry)} className="truncate px-3">{entry}</span>)}
          </div>;
        })}</div>
      </div>
    </div>
  </section>;
}
