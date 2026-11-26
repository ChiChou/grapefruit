import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Loading, LoadingRows } from '@/components/shared/Loading';
import { AddressBands } from '@/components/shared/AddressBands';
import { useFruityQuery } from '@/lib/queries';
import { useDock } from '@/context/DockContext';
import { useSession } from '@/context/SessionContext';
import { useList } from '@/lib/use-list';
import { bytes } from '@/lib/regions';

export function DyldCacheTab() {
  const { pid } = useSession(), { openFilePanel } = useDock();
  const [filter, setFilter] = useState(''), [scope, setScope] = useState('all'), [path, setPath] = useState(''), [files, setFiles] = useState(false);
  const [asked, setAsked] = useState(false);
  const [symbolFilter, setSymbolFilter] = useState(''), [term, setTerm] = useState(''), [mapping, setMapping] = useState('');
  const query = useFruityQuery(['dyld-cache'], (api) => api.dyld.capture(), { enabled: false, retry: false });
  const detail = useFruityQuery(['dyld-image', path], (api) => api.dyld.inspect(path), { enabled: !!path, retry: false });
  const symbols = useFruityQuery(['dyld-symbols', path, term], (api) => api.dyld.symbols(path, term), { enabled: asked && !!path, retry: false });
  const images = useMemo(() => (query.data?.images ?? []).filter((image) => image.path.toLowerCase().includes(filter.toLowerCase()) && (scope === 'all' || (scope === 'loaded') === image.loaded)), [query.data, filter, scope]);
  const active = query.data?.images.find((image) => image.path === path);
  const host = useRef<HTMLDivElement>(null), symbolHost = useRef<HTMLDivElement>(null);
  const rows = useVirtualizer({ count: images.length, getScrollElement: () => host.current, estimateSize: () => 46, overscan: 6 });
  const keys = useList(host, { count: images.length, scroll: (i) => rows.scrollToIndex(i) });
  const symbolsList = useVirtualizer({ count: symbols.data?.items.length ?? 0, getScrollElement: () => symbolHost.current, estimateSize: () => 40, overscan: 6 });
  const symbolKeys = useList(symbolHost, { count: symbols.data?.items.length ?? 0, scroll: (i) => symbolsList.scrollToIndex(i) });
  const bands = useMemo(() => path ? (detail.data?.segments ?? []).map((s, i) => ({ id: String(i), name: s.name, start: s.address, size: s.size, protection: s.protection })) : (query.data?.mappings ?? []).map((m, i) => ({ id: String(i), name: m.file?.split('/').at(-1) ?? `Mapping ${i + 1}`, start: m.address, size: m.size, protection: m.protection })), [query.data, detail.data, path]);
  const range = bands.find((s) => s.id === mapping);
  const open = (component: string, label: string) => active?.loaded && openFilePanel({ id: `${component}:${path}`, component, title: `${path.split('/').at(-1)}: ${label}`, params: { path, workspacePid: pid } });
  return <div className="@container flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-3 border-b px-3 py-1 text-xs"><Button size="xs" variant="ghost" disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? 'animate-spin' : ''} />{query.data ? 'Refresh cache' : 'Load shared cache'}</Button>{query.data && <><span>{images.length} / {query.data.total} images</span><span>{bytes(query.data.size)}</span><time className="text-muted-foreground">{new Date(query.data.capturedAt).toLocaleTimeString()}</time><Button size="xs" variant="ghost" aria-pressed={files} onClick={() => setFiles(!files)}>Cache files ({query.data.files.length})</Button></>}</div>
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.partial && <p role="status" className="border-b px-3 py-1 text-xs text-muted-foreground">Partial metadata capture; limits reached.</p>}
    {query.data?.issues.map((issue, i) => <p key={i} role="alert" className="px-3 py-1 text-xs text-destructive">{issue}</p>)}
    {files && query.data && <div className="max-h-40 shrink-0 overflow-auto border-b px-3 py-2 font-mono text-xs"><p className="mb-2 text-muted-foreground">UUID {query.data.uuid}</p>{query.data.files.map((file) => <p key={file} className="break-all">{file}</p>)}</div>}
    {!query.data ? query.isFetching ? <LoadingRows /> : <p className="p-4 text-xs text-muted-foreground">Load the active dyld cache catalog and mapping metadata.</p> : <div className="flex min-h-0 flex-1 flex-col @[850px]:flex-row">
      <aside aria-label="Cached images" className="flex min-h-0 max-h-[35%] flex-col border-b @[850px]:max-h-none @[850px]:w-72 @[850px]:shrink-0 @[850px]:border-b-0 @[850px]:border-r"><div className="space-y-2 border-b p-2"><Input aria-label="Filter cached images" placeholder="Framework or library" value={filter} onChange={(e) => setFilter(e.target.value)} className="h-7 text-xs" /><div className="flex gap-2"><select aria-label="Cache image scope" className="h-7 flex-1 rounded border bg-background text-xs" value={scope} onChange={(e) => setScope(e.target.value)}><option value="all">All cached images</option><option value="loaded">Loaded in this process</option><option value="unloaded">Not loaded</option></select><Button size="xs" variant="ghost" onClick={() => { setPath(''); setAsked(false); setMapping(''); }}>Mappings</Button></div></div><div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto"><div style={{ height: rows.getTotalSize(), position: 'relative' }}>{rows.getVirtualItems().map((row) => { const image = images[row.index]; return <button key={image.path} data-nav-index={row.index} aria-label={`Cached image ${image.path}`} aria-pressed={path === image.path} title={image.path} className="absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 aria-pressed:bg-accent" style={{ top: row.start, height: row.size }} onClick={() => { setPath(image.path); setAsked(false); setMapping(''); setTerm(''); setSymbolFilter(''); }}><div className="truncate">{image.path.split('/').at(-1)}</div><div className="truncate font-mono text-muted-foreground">{image.loaded ? image.address : 'Not loaded'}</div></button>; })}</div></div></aside>
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        {active && <div className="space-y-2 border-b p-3 text-xs"><h2 className="break-all font-mono">{active.path}</h2><div className="flex flex-wrap items-center gap-2"><span className="text-muted-foreground">{active.loaded ? 'Loaded in this process' : 'Cached, not loaded in this process'}</span>{active.loaded && <><Button size="xs" variant="ghost" onClick={() => open('binaryLayout', 'Layout')}>Binary layout</Button><Button size="xs" variant="ghost" onClick={() => open('moduleExported', 'Exports')}>Exports</Button><Button size="xs" variant="ghost" onClick={() => open('moduleGraph', 'Dependencies')}>Dependencies</Button></>}</div></div>}
        {detail.error && path && <p role="alert" className="p-3 text-xs text-destructive">{detail.error.message}</p>}
        {path && detail.data?.issues.map((issue, i) => <p role="alert" key={i} className="px-3 py-1 text-xs text-destructive">{issue}</p>)}
        <div className="min-h-40 flex-1">{path && detail.isPending ? <Loading /> : <AddressBands key={path || 'mappings'} items={bands} selected={mapping} select={setMapping} />}</div>
        {range && <div className="flex shrink-0 flex-wrap items-center gap-3 border-t px-3 py-2 text-xs"><span className="font-mono">{range.name} ({range.start})</span><span>{bytes(range.size)}</span><span>{range.protection}</span><Button size="xs" variant="secondary" disabled={!range.protection.includes('r')} onClick={() => openFilePanel({ id: `memory_${range.start}`, component: 'memory', title: range.name, params: { address: range.start, size: Math.min(2048, range.size), workspacePid: pid } })}>Read bytes</Button></div>}
        {active && <form className="flex min-h-10 shrink-0 items-center gap-2 border-t px-3 py-1" onSubmit={(e) => { e.preventDefault(); setAsked(true); if (term === symbolFilter) void symbols.refetch(); else { setTerm(symbolFilter); } }}><Input aria-label="Cache symbol filter" placeholder="Local symbol filter" className="h-7 max-w-xs text-xs" value={symbolFilter} onChange={(e) => setSymbolFilter(e.target.value)} /><Button size="xs" variant="ghost" disabled={symbols.isFetching} type="submit">Load local symbols</Button></form>}
        {symbols.error && active && <p role="alert" className="p-3 text-xs text-destructive">{symbols.error.message}</p>}
        {symbols.isFetching && <p role="status" className="px-3 py-1 text-xs">Loading local symbols…</p>}
        {active && symbols.data && <><p className="border-t px-3 py-1 text-xs text-muted-foreground">{symbols.data.available ? `${symbols.data.items.length} matching local symbols${symbols.data.partial ? ' (partial scan)' : ''}` : 'Local symbol data unavailable on this device'}{!active.loaded && ' (unslid values)'}</p><div ref={symbolHost} {...symbolKeys} className="h-40 shrink-0 overflow-auto"><div style={{ height: symbolsList.getTotalSize(), position: 'relative' }}>{symbolsList.getVirtualItems().map((row) => { const symbol = symbols.data!.items[row.index]; return <button key={row.index} data-nav-index={row.index} disabled={!symbol.address} title={symbol.name} className="absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40" style={{ top: row.start, height: row.size }} onClick={() => openFilePanel({ id: `memory_${symbol.address}`, component: 'memory', title: symbol.name, params: { address: symbol.address, size: 256, workspacePid: pid } })}><div className="truncate font-mono">{symbol.name}</div><div className="font-mono text-muted-foreground">{symbol.address ?? symbol.value}</div></button>; })}</div></div>{symbols.data.issues.map((issue, i) => <p role="alert" key={i} className="px-3 text-xs text-destructive">{issue}</p>)}</>}
      </div>
    </div>}
  </div>;
}
