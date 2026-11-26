import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Minus, Plus, Scan, Focus } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useList } from '@/lib/use-list';
import { color, bytes } from '@/lib/regions';

export interface Band { id: string; name: string; start: string; size: number; protection: string }
const hex = (n: bigint) => `0x${n.toString(16)}`;
export function AddressBands({ items, selected, select, points = [] }: { items: Band[]; selected?: string; select(id: string): void; points?: { name: string; address: string }[] }) {
  const extent = useMemo(() => {
    if (!items.length) return [0n, 1n] as const;
    return [items.reduce((n, i) => BigInt(i.start) < n ? BigInt(i.start) : n, BigInt(items[0].start)), items.reduce((n, i) => BigInt(i.start) + BigInt(i.size) > n ? BigInt(i.start) + BigInt(i.size) : n, 0n)] as const;
  }, [items]);
  const [window, setWindow] = useState<readonly [bigint, bigint] | null>(null);
  const [start, end] = window ?? extent, span = end > start ? end - start : 1n;
  const active = items.find((item) => item.id === selected);
  const host = useRef<HTMLDivElement>(null);
  const rows = useVirtualizer({ count: items.length, getScrollElement: () => host.current, estimateSize: () => 32, overscan: 5 });
  const keys = useList(host, { count: items.length, scroll: (i) => rows.scrollToIndex(i) });
  const zoom = (factor: number) => { const middle = (start + end) / 2n, width = factor > 1 ? span / 2n : span * 2n; const half = width > 1n ? width / 2n : 1n; setWindow([middle > half ? middle - half : 0n, middle + half]); };
  return <div className="flex h-full min-h-0 flex-col" aria-label="Binary address bands">
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b p-2 text-xs">
      <Button size="icon-xs" variant="ghost" aria-label="Zoom address map out" onClick={() => zoom(0.5)}><Minus /></Button>
      <Button size="icon-xs" variant="ghost" aria-label="Zoom address map in" onClick={() => zoom(2)}><Plus /></Button>
      <Button size="xs" variant="ghost" onClick={() => setWindow(null)}><Scan />Fit</Button>
      <Button size="xs" variant="ghost" disabled={!active} onClick={() => active && setWindow([BigInt(active.start), BigInt(active.start) + BigInt(Math.max(1, active.size))])}><Focus />Selection</Button>
      <Button size="xs" variant="ghost" aria-label="Pan to lower addresses" onClick={() => { const delta = start < span / 2n ? start : span / 2n; setWindow([start - delta, end - delta]); }}>Lower</Button>
      <Button size="xs" variant="ghost" aria-label="Pan to higher addresses" onClick={() => setWindow([start + span / 2n, end + span / 2n])}>Higher</Button>
    </div>
    <div className="flex justify-between gap-2 border-b px-3 py-2 font-mono text-[11px] text-muted-foreground"><span>{hex(start)}</span><span>{hex(end)}</span></div>
    <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto"><div style={{ height: rows.getTotalSize(), position: 'relative' }}>{rows.getVirtualItems().map((row) => {
      const item = items[row.index], lo = BigInt(item.start), hi = lo + BigInt(item.size);
      const left = lo > start ? lo : start, right = hi < end ? hi : end;
      const x = Number((left - start) * 10000n / span) / 100, width = right > left ? Number((right - left) * 10000n / span) / 100 : 0;
      return <button key={item.id} data-nav-index={row.index} aria-label={`Range ${item.name}`} aria-pressed={selected === item.id} onClick={() => select(item.id)} title={`${item.name}\n${item.start}\n${bytes(item.size)}\n${item.protection}`} className="absolute inset-x-0 flex items-center gap-3 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 aria-pressed:bg-accent" style={{ top: row.start, height: row.size }}><span className="w-32 shrink-0 truncate font-mono">{item.name}</span><span className="relative h-4 flex-1 border-x border-border/30">{width > 0 && <span className="absolute h-full min-w-px rounded-sm opacity-70" style={{ left: `${x}%`, width: `${width}%`, background: color(item.protection) }} />}{points.filter((point) => { const n = BigInt(point.address); return n >= lo && n < hi && n >= start && n < end; }).slice(0, 200).map((point, i) => <span key={i} title={`${point.name} (${point.address})`} className="absolute inset-y-0 w-px bg-foreground" style={{ left: `${Number((BigInt(point.address) - start) * 10000n / span) / 100}%` }} />)}</span><span className="w-16 shrink-0 text-right text-muted-foreground">{bytes(item.size)}</span></button>;
    })}</div></div>
  </div>;
}
