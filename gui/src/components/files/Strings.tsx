import { useDeferredValue, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { Analysis, File, Item } from "@/lib/analysis/types";
import { entry, encodings, stride, value } from "@/lib/analysis/strings";
import { address } from "@/lib/analysis/model";
import { Input } from "../ui/input";

export function Strings({ file, analysis, select, open }: { file: File; analysis: Analysis; select(item: Item): void; open(offset: number): void }) {
  const query = useQuery({ queryKey: ["binary-strings", file.id, analysis.referenceKey], queryFn: () => analysis.strings!, staleTime: Infinity });
  const [search, setSearch] = useState("");
  const [source, setSource] = useState("all");
  const [selected, setSelected] = useState<number>();
  const filter = useDeferredValue(search.toLowerCase());
  const scroll = useRef<HTMLDivElement>(null);
  const rows = useMemo(() => {
    if (!query.data) return [];
    const result: number[] = [];
    for (let i = 0; i < query.data.byteLength / stride; i++) {
      const item = entry(query.data, i);
      if (source !== "all" && item.format !== (source === "format")) continue;
      if (!filter || value(file.data, item).toLowerCase().includes(filter)) result.push(i);
    }
    return result;
  }, [query.data, file.data, filter, source]);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroll.current, estimateSize: () => 28, overscan: 12 });
  return <section aria-label="Strings" className="flex h-full min-h-0 flex-col text-xs">
    <div className="flex shrink-0 items-center gap-2 border-b p-2"><Input aria-label="Search strings" placeholder="Search strings…" className="h-7 flex-1" value={search} onChange={(event) => setSearch(event.target.value)} /><select aria-label="String source" className="h-7 rounded border bg-background px-2" value={source} onChange={(event) => setSource(event.target.value)}><option value="all">All strings</option><option value="format">Format</option><option value="scan">Raw scan</option></select><span className="text-muted-foreground">{rows.length.toLocaleString()}</span></div>
    {query.error ? <p role="alert" className="p-3 text-destructive">{query.error.message}</p> : query.isPending ? <p role="status" className="p-3">Scanning strings…</p> : <div ref={scroll} className="min-h-0 flex-1 overflow-auto">
      <table aria-label="Strings" className="w-full table-fixed text-left font-mono"><thead className="sticky top-0 z-10 bg-sidebar text-muted-foreground"><tr className="h-7 [&>th]:px-2 [&>th]:font-normal"><th className="w-32">Address</th><th className="w-28">File offset</th><th className="w-24">Encoding</th><th className="w-20">Bytes</th><th className="w-24">Source</th><th className="w-16">Refs</th><th>Value</th></tr></thead><tbody>
        <tr aria-hidden><td colSpan={7} style={{ height: virtual.getVirtualItems()[0]?.start ?? 0 }} /></tr>
        {virtual.getVirtualItems().map((row) => {
          const id = rows[row.index], item = entry(query.data!, id);
          const region = [...(analysis.image?.sections.filter((region) => analysis.image?.info.format !== "ELF" || !!((region.flags ?? 0) & 2)) ?? []), ...(analysis.image?.segments ?? [])].find((region) => item.offset >= region.offset && item.offset - region.offset < region.file_size);
          const addr = region ? Number(region.address) + item.offset - region.offset : undefined;
          const text = value(file.data, item, 4096);
          return <tr key={id} aria-selected={selected === id} className="h-7 cursor-default border-t border-border/40 hover:bg-accent/50 aria-selected:bg-accent [&>td]:truncate [&>td]:px-2" onClick={() => { setSelected(id); select({ id: `string:${item.offset}`, name: text, address: addr }); }} onDoubleClick={() => open(item.offset)}>
            <td><button className="text-primary hover:underline" title="Open bytes" onClick={() => open(item.offset)}>{addr === undefined ? "—" : address(addr)}</button></td><td className="text-muted-foreground">{address(item.offset)}</td><td>{encodings[item.encoding].toUpperCase()}</td><td>{item.length}</td><td>{item.format ? "Format" : "Raw scan"}</td><td><Count file={file} analysis={analysis} addr={addr} /></td><td title={text} className="whitespace-pre text-pink-300">{text}</td>
          </tr>;
        })}
        <tr aria-hidden><td colSpan={7} style={{ height: Math.max(0, virtual.getTotalSize() - (virtual.getVirtualItems().at(-1)?.end ?? 0)) }} /></tr>
      </tbody></table>{!rows.length && <p className="p-3 text-muted-foreground">No strings found</p>}
    </div>}
  </section>;
}

function Count({ file, analysis, addr }: { file: File; analysis: Analysis; addr?: number }) {
  const refs = useQuery({ queryKey: ["string-reference-count", file.id, analysis.referenceKey, addr], queryFn: async () => (await analysis.references!({ id: address(addr!), name: "", address: addr }, "strings")).length, enabled: addr !== undefined && !!analysis.references, staleTime: Infinity });
  return <span title={refs.error?.message}>{addr === undefined || !analysis.references ? "—" : refs.error ? "!" : refs.data ?? "…"}</span>;
}
