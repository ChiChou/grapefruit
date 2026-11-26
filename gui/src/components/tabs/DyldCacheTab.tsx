import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Loading, LoadingRows } from '@/components/shared/Loading';
import { AddressBands } from '@/components/shared/AddressBands';
import { useFruityQuery } from '@/lib/queries';
import { useCache } from '@/lib/dyld';
import { useDock } from '@/context/DockContext';
import { useSession } from '@/context/SessionContext';
import { useList } from '@/lib/use-list';
import { bytes } from '@/lib/regions';
import type { ViewProps } from '@/lib/workspace';

export function DyldCacheTab({ params }: ViewProps<{ path?: string }>) {
  const path = params?.path ?? '';
  const { pid } = useSession(), { openFilePanel } = useDock();
  const [files, setFiles] = useState(false);
  const [asked, setAsked] = useState(false);
  const [symbolFilter, setSymbolFilter] = useState(''), [term, setTerm] = useState(''), [mapping, setMapping] = useState('');
  const { query, modules, images } = useCache();
  const detail = useFruityQuery(['dyld-image', path], (api) => api.dyld.inspect(path), { enabled: !!path, retry: false });
  const symbols = useFruityQuery(['dyld-symbols', path, term], (api) => api.dyld.symbols(path, term), { enabled: asked && !!path, retry: false });
  const active = images.find((image) => image.path === path);
  const symbolHost = useRef<HTMLDivElement>(null);
  const symbolsList = useVirtualizer({ count: symbols.data?.items.length ?? 0, getScrollElement: () => symbolHost.current, estimateSize: () => 40, overscan: 6 });
  const symbolKeys = useList(symbolHost, { count: symbols.data?.items.length ?? 0, scroll: (i) => symbolsList.scrollToIndex(i) });
  const bands = useMemo(() => path ? (detail.data?.segments ?? []).map((s, i) => ({ id: String(i), name: s.name, start: s.address, size: s.size, protection: s.protection })) : (query.data?.mappings ?? []).map((m, i) => ({ id: String(i), name: m.file?.split('/').at(-1) ?? `Mapping ${i + 1}`, start: m.address, size: m.size, protection: m.protection })), [query.data, detail.data, path]);
  const range = bands.find((s) => s.id === mapping);
  const open = (component: string, label: string) => active?.loaded && openFilePanel({ id: `${component}:${path}`, component, title: `${path.split('/').at(-1)}: ${label}`, params: { path, workspacePid: pid } });
  return <div className="@container flex h-full min-h-0 flex-col">
    {query.data && <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-3 border-b px-3 py-1 text-xs"><span>{query.data.images.length} / {query.data.total} images</span><span>{bytes(query.data.size)}</span><Button size="xs" variant="ghost" aria-pressed={files} onClick={() => setFiles(!files)}>Cache files ({query.data.files.length})</Button></div>}
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message} <Button size="xs" variant="ghost" disabled={query.isFetching} onClick={() => void query.refetch()}>Retry</Button></p>}
    {modules.error && <p role="alert" className="p-3 text-xs text-destructive">{modules.error.message} <Button size="xs" variant="ghost" disabled={modules.isFetching} onClick={() => void modules.refetch()}>Retry load state</Button></p>}
    {query.data?.partial && <p role="status" className="border-b px-3 py-1 text-xs text-muted-foreground">Partial metadata capture; limits reached.</p>}
    {query.data?.issues.map((issue, i) => <p key={i} role="alert" className="px-3 py-1 text-xs text-destructive">{issue}</p>)}
    {files && query.data && <div className="max-h-40 shrink-0 overflow-auto border-b px-3 py-2 font-mono text-xs"><p className="mb-2 text-muted-foreground">UUID {query.data.uuid}</p>{query.data.files.map((file) => <p key={file} className="break-all">{file}</p>)}</div>}
    {!query.data ? query.isFetching ? <LoadingRows /> : null : <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        {path && <div className="space-y-2 border-b p-3 text-xs"><h2 className="break-all font-mono">{path}</h2><div className="flex flex-wrap items-center gap-2"><span className="text-muted-foreground">{!active ? 'Not present in this catalog' : active.loaded === undefined ? 'Load state unavailable' : active.loaded ? 'Loaded in this process' : 'Cached, not loaded in this process'}</span>{active?.loaded && <><Button size="xs" variant="ghost" onClick={() => open('binaryLayout', 'Layout')}>Binary layout</Button><Button size="xs" variant="ghost" onClick={() => open('moduleExported', 'Exports')}>Exports</Button><Button size="xs" variant="ghost" onClick={() => open('moduleGraph', 'Dependencies')}>Dependencies</Button></>}</div></div>}
        {detail.error && path && <p role="alert" className="p-3 text-xs text-destructive">{detail.error.message} <Button size="xs" variant="ghost" disabled={detail.isFetching} onClick={() => void detail.refetch()}>Retry image</Button></p>}
        {path && detail.data?.issues.map((issue, i) => <p role="alert" key={i} className="px-3 py-1 text-xs text-destructive">{issue}</p>)}
        <div className="min-h-40 flex-1">{path && detail.isPending ? <Loading /> : <AddressBands key={path || 'mappings'} items={bands} selected={mapping} select={setMapping} />}</div>
        {range && <div className="flex shrink-0 flex-wrap items-center gap-3 border-t px-3 py-2 text-xs"><span className="font-mono">{range.name} ({range.start})</span><span>{bytes(range.size)}</span><span>{range.protection}</span><Button size="xs" variant="secondary" disabled={!range.protection.includes('r')} onClick={() => openFilePanel({ id: `memory_${range.start}`, component: 'memory', title: range.name, params: { address: range.start, size: Math.min(2048, range.size), workspacePid: pid } })}>Read bytes</Button></div>}
        {active && <form className="flex min-h-10 shrink-0 items-center gap-2 border-t px-3 py-1" onSubmit={(e) => { e.preventDefault(); setAsked(true); if (term === symbolFilter && symbols.error) void symbols.refetch(); else setTerm(symbolFilter); }}><Input aria-label="Cache symbol filter" placeholder="Local symbol filter" className="h-7 max-w-xs text-xs" value={symbolFilter} onChange={(e) => setSymbolFilter(e.target.value)} /><Button size="xs" variant="ghost" disabled={symbols.isFetching || (asked && term === symbolFilter && !symbols.error)} type="submit">{symbols.error ? "Retry local symbols" : "Load local symbols"}</Button></form>}
        {symbols.error && active && <p role="alert" className="p-3 text-xs text-destructive">{symbols.error.message}</p>}
        {symbols.isFetching && <p role="status" className="px-3 py-1 text-xs">Loading local symbols…</p>}
        {active && symbols.data && <><p className="border-t px-3 py-1 text-xs text-muted-foreground">{symbols.data.available ? `${symbols.data.items.length} matching local symbols${symbols.data.partial ? ' (partial scan)' : ''}` : 'Local symbol data unavailable on this device'}{active.loaded === false && ' (unslid values)'}</p><div ref={symbolHost} {...symbolKeys} className="h-40 shrink-0 overflow-auto"><div style={{ height: symbolsList.getTotalSize(), position: 'relative' }}>{symbolsList.getVirtualItems().map((row) => { const symbol = symbols.data!.items[row.index]; return <button key={row.index} data-nav-index={row.index} disabled={!symbol.address || !active.loaded} title={symbol.name} className="absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40" style={{ top: row.start, height: row.size }} onClick={() => openFilePanel({ id: `memory_${symbol.address}`, component: 'memory', title: symbol.name, params: { address: symbol.address, size: 256, workspacePid: pid } })}><div className="truncate font-mono">{symbol.name}</div><div className="font-mono text-muted-foreground">{symbol.address ?? symbol.value}</div></button>; })}</div></div>{symbols.data.issues.map((issue, i) => <p role="alert" key={i} className="px-3 text-xs text-destructive">{issue}</p>)}</>}
      </div>
    </div>}
  </div>;
}
