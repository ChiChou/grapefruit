import { useDeferredValue, useMemo, useState } from "react";
import { Loader2, Network, Search } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { formatSize } from "@/lib/explorer";
import type { Finding } from "@/lib/analysis/findings";
import type { Item, Section } from "@/lib/analysis/types";

type Kind = Extract<Section, "sections" | "strings" | "imports" | "exports" | "findings">;

interface Row {
  item: Item;
  name: string;
  address?: number;
  end?: number;
  offset?: number;
  size?: number;
  perm?: string;
  type?: string;
  bind?: string;
  library?: string;
  ordinal?: number;
  detail?: string;
  category?: string;
  reason?: string;
}

const num = (value: unknown) => typeof value === "number" && Number.isFinite(value) ? value : undefined;
const str = (value: unknown) => typeof value === "string" && value ? value : undefined;
const hex = (value?: number) => value === undefined ? "—" : `0x${value.toString(16)}`;

function row(item: Item, kind: Kind): Row {
  let meta: Record<string, unknown> = {};
  try { meta = item.detail ? JSON.parse(item.detail) as Record<string, unknown> : {}; } catch { /* Preserve analyzer rows with non-JSON details. */ }
  const address = item.address ?? num(meta.vaddr) ?? num(meta.plt);
  const size = kind === "sections" ? num(meta.vsize) ?? num(meta.size) : num(meta.size);
  const finding = kind === "findings" ? item as Finding : undefined;
  return {
    item,
    name: finding?.value ?? item.name,
    address,
    end: kind === "sections" && address !== undefined && size !== undefined ? address + size : undefined,
    offset: num(meta.offset) ?? num(meta.paddr),
    size,
    perm: str(meta.permissions) ?? str(meta.perm),
    type: str(meta.type),
    bind: str(meta.bind),
    library: str(meta.libname) ?? str(meta.library),
    ordinal: num(meta.ordinal),
    detail: item.detail,
    category: finding?.category,
    reason: finding?.reason,
  };
}

function Cells({ entry, kind }: { entry: Row; kind: Kind }) {
  if (kind === "sections") return <>
    <td className="max-w-80 truncate px-3 py-2 font-mono" title={entry.name}>{entry.name}</td><td className="whitespace-nowrap px-3 py-2 font-mono text-muted-foreground">{hex(entry.address)}</td><td className="whitespace-nowrap px-3 py-2 font-mono text-muted-foreground">{hex(entry.end)}</td><td className="whitespace-nowrap px-3 py-2 font-mono text-muted-foreground">{hex(entry.offset)}</td><td className="whitespace-nowrap px-3 py-2 text-right font-mono" title={entry.size === undefined ? undefined : hex(entry.size)}>{entry.size === undefined ? "—" : formatSize(entry.size)}</td><td className="whitespace-nowrap px-3 py-2 font-mono">{entry.perm ?? "—"}</td><td className="whitespace-nowrap px-3 py-2 text-muted-foreground">{entry.type ?? "—"}</td>
  </>;
  if (kind === "strings") return <>
    <td className="whitespace-nowrap px-3 py-2 font-mono text-muted-foreground">{hex(entry.address)}</td><td className="max-w-[48rem] truncate px-3 py-2 font-mono" title={entry.name}>{entry.name || '""'}</td><td className="whitespace-nowrap px-3 py-2 text-right font-mono text-muted-foreground">{entry.name.length.toLocaleString()}</td><td className="whitespace-nowrap px-3 py-2 text-muted-foreground">{entry.detail ?? "—"}</td>
  </>;
  if (kind === "findings") return <>
    <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">{entry.category ?? "—"}</td><td className="max-w-[36rem] truncate px-3 py-2 font-mono" title={entry.name}>{entry.name}</td><td className="max-w-[40rem] truncate px-3 py-2 text-muted-foreground" title={entry.reason}>{entry.reason ?? "—"}</td><td className="whitespace-nowrap px-3 py-2 font-mono text-muted-foreground">{hex(entry.address)}</td>
  </>;
  const imports = kind === "imports";
  return <>
    <td className="max-w-[32rem] truncate px-3 py-2 font-mono" title={entry.name}>{entry.name}</td>{imports && <td className="max-w-64 truncate px-3 py-2 text-muted-foreground" title={entry.library}>{entry.library ?? "—"}</td>}<td className="whitespace-nowrap px-3 py-2 font-mono text-muted-foreground">{hex(entry.address)}</td>{!imports && <td className="whitespace-nowrap px-3 py-2 text-right font-mono" title={entry.size === undefined ? undefined : hex(entry.size)}>{entry.size === undefined ? "—" : formatSize(entry.size)}</td>}<td className="whitespace-nowrap px-3 py-2">{entry.type ?? "—"}</td><td className="whitespace-nowrap px-3 py-2 text-muted-foreground">{entry.bind ?? "—"}</td><td className="whitespace-nowrap px-3 py-2 text-right font-mono text-muted-foreground">{entry.ordinal ?? "—"}</td>
  </>;
}

function Headers({ kind }: { kind: Kind }) {
  if (kind === "sections") return <><th>Name</th><th>Start</th><th>End</th><th>File offset</th><th className="text-right">Size</th><th>Access</th><th>Type</th></>;
  if (kind === "strings") return <><th>Address</th><th>Value</th><th className="text-right">Length</th><th>Kind</th></>;
  if (kind === "findings") return <><th>Category</th><th>Finding</th><th>Reason</th><th>Address</th></>;
  const imports = kind === "imports";
  return <><th>Name</th>{imports && <th>Library</th>}<th>Address</th>{!imports && <th className="text-right">Size</th>}<th>Type</th><th>Binding</th><th className="text-right">Ordinal</th></>;
}

function Xrefs({ selected, scope, kind, references, navigate }: { selected?: Row; scope: string; kind: Kind; references(item: Item): Promise<Item[]>; navigate(item: Item): void }) {
  const [open, setOpen] = useState(false);
  const query = useQuery({ queryKey: ["file-table-xrefs", scope, kind, selected?.item.id], queryFn: () => references(selected!.item), enabled: open && !!selected, staleTime: Infinity });
  const trigger = <Button size="xs" variant="ghost" disabled={!selected} title={selected ? `Cross-references to ${selected.name}` : "Select a row"}><Network className="size-3.5" />Xrefs</Button>;
  return <Popover open={open} onOpenChange={setOpen}>
    <PopoverTrigger render={trigger} />
    <PopoverContent align="end" className="max-h-80 w-96 overflow-auto p-1">
      <PopoverTitle className="truncate px-2 py-1.5 font-mono text-xs" title={selected?.name}>{selected?.name}</PopoverTitle>
      {query.isLoading ? <Loader2 className="m-3 size-4 animate-spin" /> : query.error ? <p role="alert" className="p-2 text-xs text-destructive">{query.error.message}</p> : query.data?.length ? query.data.map((ref) => <button key={`${ref.id}:${ref.detail ?? ""}`} type="button" className="flex w-full items-center gap-3 rounded px-2 py-1.5 text-left text-xs hover:bg-accent" onClick={() => { setOpen(false); navigate(ref); }}><span className="min-w-0 flex-1 truncate font-mono">{ref.name}</span><span className="shrink-0 font-mono text-[10px] text-muted-foreground">{ref.detail ?? hex(ref.address)}</span></button>) : <p className="p-2 text-xs text-muted-foreground">No cross-references</p>}
    </PopoverContent>
  </Popover>;
}

export function BinaryTable({ kind, items, scope, references, navigate }: { kind: Kind; items: Item[]; scope: string; references?(item: Item): Promise<Item[]>; navigate(item: Item): void }) {
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<Row>();
  const query = useDeferredValue(search.trim().toLowerCase());
  const data = useMemo(() => items.map((item) => row(item, kind)), [items, kind]);
  const shown = useMemo(() => query ? data.filter((entry) => `${entry.name} ${entry.library ?? ""} ${entry.reason ?? ""} ${hex(entry.address)} ${hex(entry.offset)} ${entry.perm ?? ""} ${entry.type ?? ""} ${entry.bind ?? ""}`.toLowerCase().includes(query)) : data, [data, query]);
  const selectable = kind !== "sections";
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 shrink-0 items-center gap-3 border-b px-3 py-1.5">
      <div className="relative min-w-0 max-w-md flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label={`Search ${kind}`} placeholder={`Search ${kind}`} value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-7 text-xs" /></div>
      <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">{shown.length.toLocaleString()} / {data.length.toLocaleString()}</span>
      {selectable && references && <Xrefs key={selected?.item.id} selected={selected} scope={scope} kind={kind} references={references} navigate={navigate} />}
    </div>
    <div className="min-h-0 flex-1 overflow-auto">
      <table className="w-full min-w-[760px] border-collapse text-xs">
        <thead className="sticky top-0 z-10 bg-background text-left text-muted-foreground"><tr className="border-b [&>th]:px-3 [&>th]:py-2 [&>th]:font-medium"><Headers kind={kind} /></tr></thead>
        <tbody>{shown.map((entry) => <tr key={entry.item.id} tabIndex={selectable ? 0 : undefined} aria-selected={selectable ? selected?.item.id === entry.item.id : undefined} onClick={selectable ? () => setSelected(entry) : undefined} onKeyDown={selectable ? (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setSelected(entry); } } : undefined} className={`border-b border-border/50 hover:bg-muted/40 ${selectable ? "cursor-default outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring aria-selected:bg-accent" : ""}`}><Cells entry={entry} kind={kind} /></tr>)}</tbody>
      </table>
      {!shown.length && <p role="status" className="p-4 text-xs text-muted-foreground">No {kind}</p>}
    </div>
  </div>;
}
