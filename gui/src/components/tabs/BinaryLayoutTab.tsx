import { useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Loading } from '@/components/shared/Loading';
import { AddressStack, type Band } from '@/components/shared/AddressStack';
import { usePlatformQuery } from '@/lib/queries';
import { useDock } from '@/context/DockContext';
import { useSession } from '@/context/SessionContext';
import type { ViewProps } from '@/lib/workspace';
import { bytes } from '@/lib/regions';

export function BinaryLayoutTab({ params }: ViewProps<{ path: string }>) {
  const { pid } = useSession(), { openFilePanel } = useDock();
  const query = usePlatformQuery(['binary-layout', params.path], (api) => api.symbol.layout(params.path), { retry: false });
  const [mode, setMode] = useState('runtime'), [filter, setFilter] = useState(''), [selected, select] = useState('');
  const segments = useMemo(() => (query.data?.segments ?? []).map((s, i) => ({ ...s, id: `segment:${i}`, kind: "segment" })), [query.data]);
  const sections = useMemo(() => (query.data?.sections ?? []).map((s) => ({ ...s, id: `section:${s.id}`, address: s.addr, kind: "section" })), [query.data]);
  const source = [...segments, ...sections];
  const active = source.find((s) => s.id === selected);
  const matches = (name: string) => name.toLowerCase().includes(filter.toLowerCase());
  const visible = sections.filter((s) => matches(s.name) || segments.some((segment) => matches(segment.name) && BigInt(s.address) >= BigInt(segment.address) && BigInt(s.address) + BigInt(s.size) <= BigInt(segment.address) + BigInt(segment.size)));
  const items: Band[] = segments.filter((s) => (matches(s.name) || visible.some((section) => BigInt(section.address) >= BigInt(s.address) && BigInt(section.address) + BigInt(section.size) <= BigInt(s.address) + BigInt(s.size))) && (mode === 'runtime' ? BigInt(s.address) !== 0n && s.size > 0 : s.fileSize > 0)).map((s) => ({ id: s.id, name: s.name, start: mode === 'runtime' ? s.address : s.offset, size: mode === 'runtime' ? s.size : s.fileSize, protection: s.protection }));
  const parts = visible.filter((s) => mode === 'runtime' ? BigInt(s.address) !== 0n && s.size > 0 : s.offset !== undefined && s.fileSize > 0).map((s) => ({ id: s.id, name: s.name, segment: s.segment, start: mode === 'runtime' ? s.address : s.offset!, size: mode === 'runtime' ? s.size : s.fileSize, protection: s.protection }));
  const bands = [...items, ...parts.filter((section) => !items.some((segment) => BigInt(section.start) >= BigInt(segment.start) && BigInt(section.start) + BigInt(section.size) <= BigInt(segment.start) + BigInt(segment.size)))];
  const symbols = usePlatformQuery(['binary-points', params.path, active?.address ?? '', String(active?.size)], (api) => api.symbol.points(params.path, active!.address, active!.size), { enabled: false, retry: false });
  const [symbolFilter, setSymbolFilter] = useState('');
  const points = (symbols.data?.items ?? []).filter((s) => s.name.toLowerCase().includes(symbolFilter.toLowerCase()));
  return <div className="@container flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1 text-xs">
      <select aria-label="Address coordinates" value={mode} onChange={(e) => setMode(e.target.value)} className="h-7 rounded border bg-background"><option value="runtime">Runtime addresses</option><option value="file">Header file offsets</option></select>
      <Input aria-label="Filter binary ranges" placeholder="Filter ranges" value={filter} onChange={(e) => setFilter(e.target.value)} className="h-7 max-w-xs text-xs" />
      <span className="text-muted-foreground">{items.length} segments · {parts.length} sections</span><Button size="icon-xs" variant="ghost" aria-label="Refresh binary layout" disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? 'animate-spin' : ''} /></Button>
    </div>
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.issues.map((issue) => <p key={issue} role="status" className="border-b px-3 py-2 text-xs text-muted-foreground">{issue}</p>)}
    {query.data?.partial && <p role="status" className="p-2 text-xs">Section limit reached; this capture is partial.</p>}
    {mode === 'file' && <p className="border-b px-3 py-1 text-xs text-muted-foreground">File-backed bytes only. Shared-cache offsets may refer to cache files rather than a standalone image.</p>}
    {query.isPending ? <Loading /> : <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row">
      <div className="flex min-h-48 min-w-0 flex-1 flex-col"><div className="shrink-0 border-b px-3 py-1 text-xs text-muted-foreground">Segments → Sections</div><div className="min-h-0 flex-1">{bands.length ? <AddressStack key={`${mode}:${query.data?.capturedAt}`} sections={parts} selectSection={select} items={bands} selected={selected} select={select} points={points.map((point) => ({ ...point, address: mode === "runtime" ? point.address : active?.offset ? `0x${(BigInt(active.offset) + BigInt(point.address) - BigInt(active.address)).toString(16)}` : "0x0" }))} /> : <p className="p-3 text-xs text-muted-foreground">No ranges for this view</p>}</div></div>
      {active && <aside aria-label="Binary range properties" className="flex min-h-0 max-h-[50%] flex-col border-t @[1000px]:max-h-none @[1000px]:w-96 @[1000px]:border-l @[1000px]:border-t-0">
        <div className="space-y-2 border-b p-3 text-xs"><div className="flex items-center gap-2"><h2 className="min-w-0 flex-1 truncate font-mono">{active.name}</h2><Button size="xs" variant="ghost" onClick={() => select('')}>Close</Button></div><dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1"><dt>Address</dt><dd className="font-mono">{active.address}</dd><dt>File offset</dt><dd className="font-mono">{active.offset ?? 'Not backed / unavailable'}</dd><dt>Mapped</dt><dd>{bytes(active.size)}</dd><dt>File-backed</dt><dd>{bytes(active.fileSize)}</dd><dt>Access</dt><dd>{active.protection}</dd></dl>
          <div className="flex flex-wrap gap-1"><Button size="xs" variant="secondary" disabled={!active.protection.includes('r')} onClick={() => openFilePanel({ id: `memory_${active.address}`, component: 'memory', title: active.name, params: { address: active.address, size: Math.min(active.size, 2048), workspacePid: pid } })}>Read bytes</Button><Button size="xs" variant="ghost" disabled={symbols.isFetching || active.size <= 0} onClick={() => void symbols.refetch()}>Load symbols</Button></div>
          {symbols.data && <><Input aria-label="Filter layout symbols" placeholder="Symbol name" value={symbolFilter} onChange={(e) => setSymbolFilter(e.target.value)} className="h-7 text-xs" /><p className="text-muted-foreground">{symbols.data.items.length} / {symbols.data.total} symbols. Addresses only; extents unknown.</p></>}
        </div>
        {symbols.error && <p role="alert" className="p-3 text-xs text-destructive">{symbols.error.message}</p>}
        <div className="min-h-0 flex-1 overflow-auto">{symbols.isFetching ? <Loading /> : points.slice(0, 200).map((point, i) => <button key={`${point.address}:${i}`} className="block w-full border-b border-border/30 px-3 py-2 text-left text-xs hover:bg-muted/40" onClick={() => openFilePanel({ id: `disassembly_${point.address}`, component: point.type === 'function' ? 'disassembly' : 'memory', title: point.name, params: { address: point.address, name: point.name, size: 256, workspacePid: pid } })}><div className="truncate font-mono">{point.name}</div><div className="font-mono text-muted-foreground">{point.address}</div></button>)}{points.length > 200 && <p className="p-3 text-xs text-muted-foreground">Showing 200 matches. Filter to narrow results.</p>}</div>
      </aside>}
    </div>}
  </div>;
}
