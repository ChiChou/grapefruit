import { useEffect, useMemo, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { address } from "@/lib/analysis/model";
import { highlight, plain } from "@/lib/syntax/highlight";
import type { Analysis, Item } from "@/lib/analysis/types";
import type { Op } from "@/lib/disasm/types";

function Assembly({ text, cursor, instructions, onAddress, onFollow }: { text: string; cursor?: number; instructions?: Op[]; onAddress(value: number): void; onFollow(value: number): void }) {
  const refs = new Map(instructions?.map((op) => [Number(op.address), new Set(op.refs?.map((ref) => Number(ref.to)))]));
  return <pre className="syntax min-w-max whitespace-pre p-4 font-mono text-xs leading-5" data-language="assembly"><code>{plain(text).split("\n").map((line, index) => {
    const match = line.match(/\b0x[\da-f]+\b/i);
    const value = match ? Number(match[0]) : undefined;
    return <span key={index} className={`block min-w-full ${cursor === value ? "bg-accent" : ""}`}>{line.split(/(0x[\da-f]+)/gi).map((part, i) => {
      if (i === 1 && value !== undefined) return <button key={i} data-address={part} type="button" className={`text-muted-foreground hover:text-foreground ${cursor === value ? "bg-accent" : ""}`} onClick={() => onAddress(value)}>{part}</button>;
      if (i % 2 && value !== undefined && refs.get(value)?.has(Number(part))) return <button key={i} type="button" className="text-primary hover:underline" title={`Follow ${part}`} onClick={() => onFollow(Number(part))}>{part}</button>;
      return <span key={i} dangerouslySetInnerHTML={{ __html: highlight(part || "", "assembly") }} />;
    })}</span>;
  })}</code></pre>;
}

function FunctionBlock({ analysis, fileId, item, bytes, selected, cursor, onSelect, onAddress, onFollow }: {
  analysis: Analysis;
  fileId: string;
  item: Item;
  bytes: boolean;
  selected: boolean;
  cursor?: number;
  onSelect(item: Item): void;
  onAddress(value: number): void;
  onFollow(value: number): void;
}) {
  const code = useQuery({
    queryKey: ["file-code", fileId, "linear", item.id, bytes],
    queryFn: () => analysis.disassemble(item, { bytes }),
    staleTime: Infinity,
  });
  const instructions = useQuery({ queryKey: ["file-instructions", fileId, item.id], queryFn: () => analysis.instructions!(item), enabled: !!analysis.instructions, staleTime: Infinity });
  return <section aria-current={selected ? "location" : undefined} className={`min-w-0 max-w-full overflow-hidden ${selected ? "border-l-2 border-l-primary" : "border-l-2 border-l-transparent"}`}>
    <button type="button" className={`sticky top-0 z-10 flex w-full min-w-0 items-center gap-3 overflow-hidden border-y px-3 py-1.5 text-left text-xs backdrop-blur ${selected ? "bg-accent/95" : "bg-background/95 hover:bg-accent/70"}`} onClick={() => onSelect(item)}>
      <span className="font-mono text-[11px] text-muted-foreground">{item.address === undefined ? item.id : address(item.address)}</span>
      <span className="min-w-0 flex-1 truncate font-medium">{item.name}</span>
      {item.detail && <span className="shrink-0 text-[10px] text-muted-foreground">{item.detail}</span>}
    </button>
    {code.isLoading ? <div className="h-24" /> : code.error ? <p role="alert" className="p-3 text-xs text-destructive">{code.error.message}</p> : <div className="min-w-0 max-w-full overflow-x-auto"><Assembly text={code.data ?? ""} cursor={cursor} instructions={instructions.data} onAddress={onAddress} onFollow={onFollow} /></div>}
  </section>;
}

export function BinaryDisassembly({ analysis, fileId, functions, selected, bytes, onSelect, onViewport, onFollow }: {
  analysis: Analysis;
  fileId: string;
  functions: Item[];
  selected: Item;
  bytes: boolean;
  onSelect(item: Item): void;
  onFollow(value: number): void;
  onViewport(viewport: { start: number; end: number } | undefined): void;
}) {
  const root = useRef<HTMLDivElement>(null);
  const items = useMemo(() => [...(functions.length ? functions : [selected])].sort((a, b) => (a.address ?? Number.MAX_SAFE_INTEGER) - (b.address ?? Number.MAX_SAFE_INTEGER)), [functions, selected]);
  const selectedIndex = useMemo(() => {
    const exact = items.findIndex((item) => item.id === selected.id);
    if (exact >= 0 || selected.address === undefined) return Math.max(0, exact);
    let nearest = 0;
    for (let index = 0; index < items.length; index++) if ((items[index].address ?? Number.MAX_SAFE_INTEGER) <= selected.address) nearest = index; else break;
    return nearest;
  }, [items, selected.address, selected.id]);
  const rows = useVirtualizer({ count: items.length, getScrollElement: () => root.current, estimateSize: () => 260, overscan: 2 });
  useEffect(() => {
    if (items.length) rows.scrollToIndex(selectedIndex, { align: "start" });
  }, [items.length, rows, selectedIndex]);
  const virtual = rows.getVirtualItems();
  const top = root.current?.scrollTop ?? 0;
  const bottom = top + (root.current?.clientHeight ?? 0);
  const visible = virtual.filter((row) => row.end >= top && row.start <= bottom);
  const first = items[visible[0]?.index ?? selectedIndex];
  const lastIndex = visible.at(-1)?.index ?? selectedIndex;
  const last = items[Math.min(items.length - 1, lastIndex + 1)] ?? items[lastIndex];
  const viewportStart = first?.address;
  const viewportEnd = viewportStart === undefined || last?.address === undefined ? undefined : Math.max(viewportStart + 1, last.address);
  useEffect(() => {
    onViewport(viewportStart === undefined || viewportEnd === undefined ? undefined : { start: viewportStart, end: viewportEnd });
  }, [onViewport, viewportEnd, viewportStart]);
  return <div ref={root} className="h-full min-w-0 max-w-full overflow-y-auto overflow-x-hidden bg-background">
    <div className="min-w-0 max-w-full" style={{ height: rows.getTotalSize(), position: "relative" }}>
      {virtual.map((row) => {
        const item = items[row.index];
        return <div className="min-w-0 max-w-full overflow-hidden" key={row.key} ref={rows.measureElement} data-index={row.index} style={{ position: "absolute", width: "100%", transform: `translateY(${row.start}px)` }}>
          <FunctionBlock analysis={analysis} fileId={fileId} item={item} bytes={bytes} selected={row.index === selectedIndex} cursor={selected.address} onSelect={onSelect} onAddress={(value) => onSelect({ id: address(value), name: address(value), address: value })} onFollow={onFollow} />
        </div>;
      })}
    </div>
  </div>;
}
