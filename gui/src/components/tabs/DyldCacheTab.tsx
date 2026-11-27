import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Loader2 } from 'lucide-react';
import { LoadingRows } from '@/components/shared/Loading';
import { AddressStack } from '@/components/shared/AddressStack';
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
  const [asked, setAsked] = useState(false);
  const [symbolFilter, setSymbolFilter] = useState(''), [mapping, setMapping] = useState('');
  const [selectedImage, setSelectedImage] = useState('');
  const { query, modules, images } = useCache();
  const symbols = useFruityQuery(['dyld-symbols', path], (api) => api.dyld.symbols(path), { enabled: asked && !!path, retry: false });
  const inspect = useFruityQuery(['dyld-sections', selectedImage], (api) => api.dyld.inspect(selectedImage), { enabled: !!selectedImage, retry: false });
  const active = images.find((image) => image.path === path);
  const selected = images.find((image) => image.path === selectedImage);
  const matches = useMemo(() => (symbols.data?.items ?? []).filter(symbol => symbol.name.toLowerCase().includes(symbolFilter.toLowerCase())), [symbols.data, symbolFilter]);
  const symbolHost = useRef<HTMLDivElement>(null);
  const symbolsList = useVirtualizer({ count: matches.length, getScrollElement: () => symbolHost.current, estimateSize: () => 40, overscan: 6 });
  const symbolKeys = useList(symbolHost, { count: matches.length, scroll: (i) => symbolsList.scrollToIndex(i) });
  const bands = useMemo(() => (query.data?.mappings ?? []).map((m, i) => ({ id: String(i), name: m.file?.split('/').at(-1) ?? `Mapping ${i + 1}`, start: m.address, size: m.size, protection: m.protection })), [query.data]);
  const overlays = useMemo(() => images.filter((image) => image.loaded && image.address && image.size).map((image) => ({ id: image.path, name: image.path.split('/').at(-1) ?? image.path, start: image.address!, size: image.size! })), [images]);
  const open = (component: string, label: string) => active?.loaded && openFilePanel({ id: `${component}:${path}`, component, title: `${path.split('/').at(-1)}: ${label}`, params: { path, workspacePid: pid } });
  return <div className="@container flex h-full min-h-0 flex-col">
    {query.data && <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-3 border-b px-3 py-1 text-xs">
      <span>{query.data.images.length === query.data.total ? query.data.total : `${query.data.images.length} / ${query.data.total}`} images</span>
      <span>{bytes(query.data.size)}</span>
      {!path && <><span className="h-4 border-l" /><span><i className="mr-1 inline-block size-2 bg-sky-400/50" />{overlays.length} loaded</span>{selected && <><span className="h-4 border-l" /><strong className="max-w-64 truncate font-medium" title={selected.path}>{selected.path.split('/').at(-1)}</strong>{inspect.isFetching ? <Loader2 className="size-3 animate-spin" aria-label="Loading sections" /> : inspect.error ? <><span role="alert" className="truncate text-destructive">Sections failed</span><Button size="xs" variant="ghost" onClick={() => void inspect.refetch()}>Retry</Button></> : null}</>}</>}
    </div>}
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message} <Button size="xs" variant="ghost" disabled={query.isFetching} onClick={() => void query.refetch()}>Retry</Button></p>}
    {modules.error && <p role="alert" className="p-3 text-xs text-destructive">{modules.error.message} <Button size="xs" variant="ghost" disabled={modules.isFetching} onClick={() => void modules.refetch()}>Retry load state</Button></p>}
    {query.data?.partial && <p role="status" className="border-b px-3 py-1 text-xs text-muted-foreground">Partial metadata capture; limits reached.</p>}
    {query.data?.issues.map((issue, i) => <p key={i} role="alert" className="px-3 py-1 text-xs text-destructive">{issue}</p>)}
    {!query.data ? query.isFetching ? <LoadingRows /> : null : <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        {path && <div className="space-y-2 border-b p-3 text-xs"><h2 className="break-all font-mono">{path}</h2><div className="flex flex-wrap items-center gap-2"><span className="text-muted-foreground">{!active ? 'Not present in this catalog' : active.loaded === undefined ? 'Load state unavailable' : active.loaded ? 'Loaded in this process' : 'Cached, not loaded in this process'}</span>{active?.loaded && <><Button size="xs" variant="ghost" onClick={() => open('binaryLayout', 'Layout')}>Binary layout</Button><Button size="xs" variant="ghost" onClick={() => open('moduleExported', 'Exports')}>Exports</Button><Button size="xs" variant="ghost" onClick={() => open('moduleGraph', 'Dependencies')}>Dependencies</Button></>}</div></div>}
        {!path && <div className="flex min-h-0 flex-1 flex-col">
          {inspect.data?.issues.map((issue, index) => <p role="alert" key={index} className="border-b px-3 py-1 text-[10px] text-destructive">{issue}</p>)}
          <div className="min-h-0 flex-1"><AddressStack key="dyld-pixel-columns" items={bands} selected={mapping} select={setMapping} overlays={overlays} selectedOverlay={selectedImage} selectOverlay={(id) => setSelectedImage((current) => current === id ? '' : id)} sections={(inspect.data?.sections ?? []).map((section) => ({ name: section.name, segment: section.segment, start: section.address, size: section.size, protection: section.protection }))} /></div>
        </div>}
        {active && <section className="space-y-2 border-b p-3 text-xs" aria-label="Cache local symbols">
          <h3 className="font-medium">Local symbols</h3>
          <p className="text-muted-foreground">Private symbol names stored in the shared cache. Availability depends on the device's cache files.</p>
          {!asked || symbols.error ? <Button size="xs" variant="secondary" disabled={symbols.isFetching} onClick={() => { setAsked(true); if (symbols.error) void symbols.refetch(); }}>{symbols.error ? "Retry local symbols" : "Load local symbols"}</Button> : null}
          {symbols.data?.available && <Input aria-label="Search loaded symbols" placeholder="Search loaded symbols" className="h-7 max-w-sm text-xs" value={symbolFilter} onChange={e => setSymbolFilter(e.target.value)} />}
        </section>}

        {symbols.error && active && <p role="alert" className="p-3 text-xs text-destructive">{symbols.error.message}</p>}
        {symbols.isFetching && <p role="status" className="px-3 py-1 text-xs">Loading local symbols…</p>}
        {active && symbols.data && <><p className="border-t px-3 py-1 text-xs text-muted-foreground">{symbols.data.available ? `${matches.length} / ${symbols.data.items.length} loaded local symbols${symbols.data.partial ? ' (partial scan; search covers loaded results only)' : ''}` : 'Local symbol data unavailable on this device'}{active.loaded === false && ' (unslid values)'}</p><div ref={symbolHost} {...symbolKeys} className="min-h-0 flex-1 overflow-auto"><div style={{ height: symbolsList.getTotalSize(), position: 'relative' }}>{symbolsList.getVirtualItems().map((row) => { const symbol = matches[row.index]; return <button key={row.index} data-nav-index={row.index} disabled={!symbol.address || !active.loaded} title={symbol.name} className="absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40" style={{ top: row.start, height: row.size }} onClick={() => openFilePanel({ id: `memory_${symbol.address}`, component: 'memory', title: symbol.name, params: { address: symbol.address, size: 256, workspacePid: pid } })}><div className="truncate font-mono">{symbol.name}</div><div className="font-mono text-muted-foreground">{symbol.address ?? symbol.value}</div></button>; })}</div></div>{symbols.data.issues.map((issue, i) => <p role="alert" key={i} className="px-3 text-xs text-destructive">{issue}</p>)}</>}
      </div>
    </div>}
  </div>;
}
