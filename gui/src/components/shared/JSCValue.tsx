import { useRef, useState } from "react";
import { ChevronDown, ChevronRight, Copy, X } from "lucide-react";
import { useSession } from "@/context/SessionContext";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import type { Bytes, Value, Properties, Property } from "@agent/common/console";

export interface ValueReader {
  properties(id: string, start?: number): Promise<Properties>;
  getter(id: string, key: string, symbol: boolean): Promise<{ value: Value }>;
  valueText(id: string): Promise<{ text: string; encoding: string }>;
  bytes(id: string, start?: number): Promise<Bytes>;
}

export function JSCValue({ context, reader, name, value, ancestors = [], showName = true }: { context?: string; reader?: ValueReader; name: string; value: Value; ancestors?: string[]; showName?: boolean }) {
  const { fruity } = useSession();
  const source = reader ?? (fruity && context ? {
    properties: (id: string, start = 0) => fruity.jsc.properties(context, id, start),
    getter: (id: string, key: string, symbol: boolean) => fruity.jsc.getter(context, id, key, symbol),
    valueText: (id: string) => fruity.jsc.valueText(context, id),
    bytes: (id: string, start = 0) => fruity.jsc.bytes(context, id, start),
  } : undefined);
  const [open, setOpen] = useState(false);
  const [page, setPage] = useState<Properties>();
  const [bytePage, setBytePage] = useState<Bytes>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [detail, setDetail] = useState<string>();
  const [notice, setNotice] = useState("");
  const fullValue = useRef<HTMLTextAreaElement>(null);
  const row = useRef<HTMLDivElement>(null);
  const circular = !!value.id && ancestors.includes(value.id);
  const buffer = value.type === "object" && value.description.startsWith("ArrayBuffer(");
  const expandable = !!value.id && ["object", "function"].includes(value.type) && !circular;
  async function load(start = 0) {
    if (!source || !value.id || busy) return;
    setBusy(true); setError("");
    try {
      if (buffer) {
        const result = await source.bytes(value.id, start);
        setBytePage((previous) => start && previous ? { ...result, offset: previous.offset, items: [...previous.items, ...result.items] } : result);
        setOpen(true);
        return;
      }
      const result = await source.properties(value.id, start);
      setPage((previous) => start && previous ? { ...result, items: [...previous.items, ...result.items] } : result);
      setOpen(true);
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }
  async function full() {
    try {
      const result = value.id && source ? await source.valueText(value.id) : undefined;
      setDetail(result ? JSON.parse(result.text) : value.description);
    }
    catch (e) { setError(String(e)); }
  }
  const label = value.type === "string" ? JSON.stringify(value.description) : value.type === "bigint" ? `${value.description}n` : value.description;
  const control = <button data-console-row aria-label={`Inspect ${name}`} aria-expanded={expandable ? open : undefined} disabled={busy} onClick={() => { if (expandable) { if (open) setOpen(false); else void load(); } else if (!circular) void full(); }} onKeyDown={(event) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    if (event.key === "ArrowRight" && expandable) { event.preventDefault(); if (!open) void load(); else row.current?.querySelector<HTMLElement>(":scope > [data-console-children] [data-console-row]")?.focus(); }
    if (event.key === "ArrowLeft") { event.preventDefault(); if (open) setOpen(false); else row.current?.parentElement?.closest("[data-console-node]")?.querySelector<HTMLElement>("[data-console-row]")?.focus(); }
  }} className="flex min-w-0 flex-1 items-baseline gap-2 rounded px-1 py-1 text-left font-mono text-xs focus-visible:outline-2 focus-visible:outline-ring hover:bg-accent">
    <span className="w-3 shrink-0 self-center">{expandable && (open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />)}</span>
    {showName && <span className="max-w-[35%] truncate text-muted-foreground" title={name}>{name}</span>}
    <span className={`min-w-0 flex-1 truncate ${value.type === "string" ? "text-green-800 dark:text-green-400" : value.type === "number" || value.type === "bigint" ? "text-blue-800 dark:text-blue-300" : ""}`}>{label}{value.truncated ? "…" : ""}{circular ? " [Circular reference]" : ""}</span>
    {busy && <span>Loading…</span>}
  </button>;
  return <div ref={row} data-console-node className="min-w-0">
    <div className="flex min-w-0 items-center gap-1">
      {expandable || circular ? control : <Popover open={detail !== undefined} onOpenChange={(next) => { if (!next) setDetail(undefined); }}><PopoverTrigger render={control} /><PopoverContent initialFocus={fullValue} side="top" align="start" className="w-[min(36rem,calc(100vw-2rem))] gap-0 overflow-hidden p-0">
        <header className="flex items-center gap-1 border-b px-2 py-1"><span className="min-w-0 flex-1 truncate px-1 text-xs">{name}</span><Button size="icon-sm" variant="ghost" aria-label="Copy full value" onClick={() => void navigator.clipboard.writeText(detail ?? "").then(() => setNotice("Copied full value")).catch(() => setNotice("Copy failed. Select the value to copy manually."))}><Copy /></Button><Button size="icon-sm" variant="ghost" aria-label="Close value details" onClick={() => setDetail(undefined)}><X /></Button></header>
        <textarea ref={fullValue} aria-label="Full value" readOnly value={detail ?? ""} className="h-48 w-full resize-none bg-background p-3 font-mono text-xs outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring" />
        {notice && <p role="status" className="border-t px-3 py-1 text-xs">{notice}</p>}
      </PopoverContent></Popover>}
    </div>
    {error && <p role="alert" className="px-5 text-xs text-destructive">{error}</p>}
    {open && buffer && bytePage && <div data-console-children className="ml-4 border-l pl-1"><HexBytes value={bytePage} />{bytePage.next !== undefined && <button className="px-3 py-2 text-xs underline" disabled={busy} onClick={() => void load(bytePage.next)}>Load more bytes ({bytePage.items.length} / {bytePage.total})</button>}</div>}
    {open && !buffer && page && <div data-console-children className="ml-4 border-l pl-1">
      {source && page.items.map((property) => <PropertyRow key={`${property.symbol}:${property.key}`} reader={source} parent={value.id!} property={property} ancestors={[...ancestors, value.id!]} />)}
      {page.next !== undefined && <button className="px-3 py-2 text-xs underline" disabled={busy} onClick={() => void load(page.next)}>Load more properties ({page.items.length} / {page.total})</button>}
      {page.prototype && <JSCValue context={context} reader={source} name="[[Prototype]]" value={page.prototype} ancestors={[...ancestors, value.id!]} />}
      {!page.items.length && <p className="px-3 py-1 text-xs text-muted-foreground">No own properties</p>}
      <button className="px-3 py-1 text-xs underline" disabled={busy} onClick={() => void load()}>Refresh properties</button>
    </div>}
  </div>;
}

function PropertyRow({ reader, parent, property, ancestors }: { reader: ValueReader; parent: string; property: Property; ancestors: string[] }) {
  const [result, setResult] = useState<Value>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  if (property.value || result) return <JSCValue reader={reader} name={property.name} value={property.value ?? result!} ancestors={ancestors} />;
  return <div className="px-5 py-1 text-xs"><span className="font-mono">{property.name}</span> <span className="text-muted-foreground">{property.getter ? "Getter" : "Setter only"}</span>{property.getter && <button data-console-row disabled={busy} className="ml-2 rounded underline focus-visible:outline-2 focus-visible:outline-ring" aria-label={`Evaluate getter ${property.name}`} onClick={() => {
    setBusy(true); setError("");
    void reader.getter(parent, property.key, property.symbol).then((response) => setResult(response.value)).catch((e) => setError(String(e))).finally(() => setBusy(false));
  }}>Evaluate getter</button>}{error && <p role="alert" className="text-destructive">{error}</p>}</div>;
}

function HexBytes({ value }: { value: Bytes }) {
  const rows = Array.from({ length: Math.ceil(value.items.length / 16) }, (_, index) => {
    const offset = value.offset + index * 16;
    const bytes = value.items.slice(index * 16, index * 16 + 16);
    const hex = bytes.map((byte) => byte.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const ascii = bytes.map((byte) => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".").join("");
    return `${offset.toString(16).padStart(8, "0")}  ${hex}  ${ascii}`;
  });
  return <pre aria-label="ArrayBuffer hex view" className="max-h-64 overflow-auto whitespace-pre p-2 font-mono text-xs leading-5">{rows.join("\n") || "Empty ArrayBuffer"}</pre>;
}
