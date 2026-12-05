import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import type { Analysis, File, Item, Location, Section } from "@/lib/analysis/types";
import { Listing } from "./Listing";

export function References({ file, analysis, item, section, navigate }: { file: File; analysis: Analysis; item?: Item; section: Section; navigate(location: Location): void }) {
  const [direction, setDirection] = useState<"incoming" | "outgoing">("incoming");
  const outgoing = direction === "outgoing";
  const fn = useMemo(() => section === "functions" && item ? analysis.lists.functions?.find((fn) => fn.id === item.id || (fn.address !== undefined && item.address !== undefined && item.address >= fn.address && item.address < fn.address + (fn.size ?? 0))) : undefined, [analysis, item, section]);
  const target = outgoing ? fn : item;
  const supported = outgoing ? !!analysis.uses && !!fn : !!analysis.references;
  const refs = useQuery({
    queryKey: ["file-references", file.id, analysis.referenceKey, direction, section, target?.id, target?.address],
    queryFn: async () => outgoing ? analysis.uses!(target!) : (await analysis.references!(target!, section)).map((item) => ({ section: "functions" as const, item })),
    enabled: !!target && supported,
    staleTime: Infinity,
  });
  const links = useMemo(() => new Map((refs.data ?? []).map((link) => [`${link.section}:${link.item.id}`, link])), [refs.data]);
  const rows = useMemo(() => [...links].map(([id, link]) => ({ ...link.item, id, detail: outgoing ? ({ functions: "Method / function", strings: "String", types: "Type", symbols: "Symbol", imports: "Import", exports: "Export" } as Partial<Record<Section, string>>)[link.section] ?? "Reference" : link.item.detail })), [links, outgoing]);
  return <section aria-label="References panel" className="flex h-full min-h-0 flex-col">
    <div role="group" aria-label="Reference direction" className="flex shrink-0 border-b text-[11px]">
      {([ ["incoming", "Referenced by"], ["outgoing", "References"] ] as const).map(([value, label]) => <button key={value} type="button" disabled={value === "outgoing" && !analysis.uses} title={value === "outgoing" && !analysis.uses ? "Outgoing references are unavailable for this format" : label} aria-pressed={direction === value} onClick={() => setDirection(value)} className={`min-w-0 flex-1 border-b-2 px-2 py-2 hover:enabled:bg-accent disabled:opacity-40 ${direction === value ? "border-primary text-foreground" : "border-transparent text-muted-foreground"}`}>{label}</button>)}
    </div>
    <div className="flex h-7 shrink-0 items-center gap-2 border-b px-3 text-[11px] text-muted-foreground"><span className="min-w-0 flex-1 truncate font-mono" title={target?.name}>{target?.name ?? "No selection"}</span>{target && supported && <span>{refs.isFetching ? "…" : rows.length}</span>}</div>
    {!item ? <p className="p-3 text-xs text-muted-foreground">Select an instruction, function or symbol.</p> : !supported ? <p className="p-3 text-xs text-muted-foreground">{outgoing && !fn ? "Select a function to see what it references." : "Reference analysis is unavailable for this format."}</p> : refs.isLoading ? <div role="status" className="flex items-center gap-2 p-3 text-xs text-muted-foreground"><Loader2 className="size-3 animate-spin" />Loading references…</div> : refs.error ? <p role="alert" className="p-3 text-xs text-destructive">{refs.error.message}</p> : !rows.length ? <p className="p-3 text-xs text-muted-foreground">{outgoing ? "No outgoing references found." : "No incoming references found."}</p> : <Listing details items={rows} onSelect={(row) => { const link = links.get(row.id)!; navigate({ section: link.section, item: link.item.id }); }} />}
  </section>;
}
