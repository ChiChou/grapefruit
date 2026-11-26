import { useEffect, useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Minus, Plus, Scan, Focus } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useList } from '@/lib/use-list';
import { color, bytes } from '@/lib/regions';
import { layout, minimum, gapHeight, type Band } from '@/lib/address-stack';

export type { Band } from '@/lib/address-stack';
const hex = (n: bigint) => `0x${n.toString(16)}`;
export function AddressStack({ items, selected, select, points = [] }: { items: Band[]; selected?: string; select(id: string): void; points?: { name: string; address: string }[] }) {
  const [zoom, setZoom] = useState(1), [height, setHeight] = useState(400);
  const host = useRef<HTMLDivElement>(null);
  const anchor = useRef<{ id: string; fraction: number } | null>(null);
  const model = useMemo(() => layout(items, height, zoom), [items, height, zoom]);
  const ranges = useMemo(() => model.entries.filter((entry) => entry.item), [model]);
  const active = model.entries.find((entry) => entry.item?.id === selected);
  const rows = useVirtualizer({ count: model.entries.length, getScrollElement: () => host.current, estimateSize: (index) => model.entries[index].height, overscan: 5 });
  const keys = useList(host, { count: ranges.length, scroll: (index) => rows.scrollToIndex(model.entries.indexOf(ranges[index])) });
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => { if (entry.contentRect.height > 0) setHeight(entry.contentRect.height); });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    rows.measure();
    const saved = anchor.current;
    if (!saved || !host.current) return;
    const entry = model.entries.find((entry) => entry.id === saved.id);
    if (entry) host.current.scrollTop = entry.top + saved.fraction * entry.height - height / 2;
    anchor.current = null;
  }, [model, height, rows]);
  const changeZoom = (value: number, selection = false) => {
    const middle = (host.current?.scrollTop ?? 0) + height / 2;
    const entry = selection ? active : model.entries.find((entry) => entry.top <= middle && entry.top + entry.height > middle);
    if (entry) anchor.current = { id: entry.id, fraction: selection ? 0.5 : (middle - entry.top) / entry.height };
    setZoom(Math.max(0, Math.min(128, value)));
    if (value === zoom && selection && active && host.current) host.current.scrollTop = active.top + active.height / 2 - height / 2;
  };
  const live = useRef({ zoom, changeZoom });
  live.current = { zoom, changeZoom };
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      live.current.changeZoom(Math.max(0.125, live.current.zoom) * (event.deltaY < 0 ? 1.25 : 0.8));
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => element.removeEventListener('wheel', wheel);
  }, []);
  return <div className="flex h-full min-h-0 flex-col" aria-label="Address stack">
    <div className="flex min-h-9 shrink-0 flex-wrap items-center gap-1 border-b px-2 py-1 text-xs">
      <Button size="icon-xs" variant="ghost" aria-label="Zoom address stack out" onClick={() => changeZoom(zoom / 2)}><Minus /></Button>
      <Button size="xs" variant="ghost" aria-label="Reset address zoom to 100%" onClick={() => changeZoom(1)}>{Math.round(zoom * 100)}%</Button>
      <Button size="icon-xs" variant="ghost" aria-label="Zoom address stack in" onClick={() => changeZoom(Math.max(0.125, zoom) * 2)}><Plus /></Button>
      <Button size="xs" variant="ghost" onClick={() => { anchor.current = null; setZoom(Math.max(0, (height - ranges.length * minimum - (model.entries.length - ranges.length) * gapHeight) / height)); host.current?.scrollTo({ top: 0 }); }}><Scan />Fit</Button>
      <Button size="xs" variant="ghost" disabled={!active} onClick={() => { if (active) { const share = model.total ? Number(BigInt(active.item!.size) * 1_000_000n / model.total) / 1_000_000 : 0; changeZoom(share ? (height * 0.7 - minimum) / (share * height) : zoom, true); } }}><Focus />Selection</Button>
      <span className="ml-auto text-[11px] text-muted-foreground" title="Ranges are ordered by address. Gaps are condensed; small ranges have a minimum height so their labels remain readable.">{ranges.length} ranges</span>
    </div>
    <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto">
      {!model.entries.length ? <p className="p-3 text-xs text-muted-foreground">No ranges</p> : <div style={{ height: model.height, position: 'relative' }}>{rows.getVirtualItems().map((row) => {
        const entry = model.entries[row.index], item = entry.item;
        if (!item) return <div key={entry.id} aria-label={`Address gap ${hex(entry.start)} to ${hex(entry.end)}`} className="absolute inset-x-0 flex items-center gap-3 px-3 text-[10px] text-muted-foreground" style={{ top: entry.top, height: entry.height }}><span className="w-32 shrink-0 font-mono">{hex(entry.start)}</span><span className="flex-1 border-t border-dashed border-border" /><span>{bytes(entry.end - entry.start)} gap</span></div>;
        const marks = points.filter((point) => { const address = BigInt(point.address); return address >= entry.start && address < entry.end; }).slice(0, 200);
        return <button key={item.id} data-nav-index={entry.index} aria-label={`Range ${item.name}`} aria-pressed={selected === item.id} onClick={() => select(item.id)} title={`${item.name}\n${hex(entry.start)} to ${hex(entry.end)}\n${bytes(item.size)}\n${item.protection}${entry.overlap ? '\nOverlaps another range' : ''}`} className="absolute inset-x-0 flex gap-3 px-3 text-left text-xs outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring" style={{ top: entry.top, height: entry.height }}>
          <span className="flex w-32 shrink-0 flex-col justify-between py-2 font-mono text-[10px] text-muted-foreground"><span>{hex(entry.start)}</span>{entry.height > 70 && <span>{hex(entry.end)}</span>}</span>
          <span className={`relative min-w-0 flex-1 overflow-hidden rounded-sm border border-l-[3px] ${selected === item.id ? 'ring-1 ring-inset ring-foreground/50' : 'hover:brightness-125'}`} style={{ borderLeftColor: color(item.protection), backgroundColor: `color-mix(in srgb, ${color(item.protection)} 12%, var(--background))` }}>
            <span className="sticky top-0 z-10 flex min-h-10 items-center gap-2 px-3"><span className="min-w-0 flex-1 truncate font-mono">{item.name}</span>{entry.overlap && <span className="text-[10px] text-muted-foreground">Overlap</span>}<span className="shrink-0 text-[11px] text-muted-foreground">{bytes(item.size)}</span><span className="shrink-0 font-mono text-[10px] text-muted-foreground">{item.protection}</span></span>
            {marks.map((point, index) => <span key={index} title={`${point.name} (${point.address})`} className="pointer-events-auto absolute inset-x-0 border-t border-foreground/30" style={{ top: `${Number((BigInt(point.address) - entry.start) * 10000n / (entry.end - entry.start || 1n)) / 100}%` }} />)}
          </span>
        </button>;
      })}</div>}
    </div>
  </div>;
}
