import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Loading } from '@/components/shared/Loading';
import { ArchiveGraph } from '@/components/shared/ArchiveGraph';
import { usePlatformQuery } from '@/lib/queries';
import { graph } from '@/lib/module-graph';
import { useDock } from '@/context/DockContext';
import { useSession } from '@/context/SessionContext';
import { useList } from '@/lib/use-list';
import type { ViewProps } from '@/lib/workspace';

export function ModuleGraphTab({ params }: ViewProps<{ path: string }>) {
  const { pid } = useSession(), { openFilePanel } = useDock();
  const [mode, setMode] = useState<'all' | 'declared' | 'resolved'>('all'), [selected, select] = useState(''), [filter, setFilter] = useState('');
  const query = usePlatformQuery(['module-links', params.path], (api) => api.symbol.links(params.path), { retry: false });
  const model = useMemo(() => graph(query.data ? [query.data] : [], mode), [query.data, mode]);
  const index = Math.max(0, model.images.findIndex((image) => image.key === selected)), active = model.images[index];
  const imports = (active?.imports ?? []).filter((imp) => imp.name.toLowerCase().includes(filter.toLowerCase()));
  const host = useRef<HTMLDivElement>(null);
  const rows = useVirtualizer({ count: imports.length, getScrollElement: () => host.current, estimateSize: () => 46, overscan: 5 });
  const keys = useList(host, { count: imports.length, scroll: (i) => rows.scrollToIndex(i) });
  const open = (component: string, label: string) => active?.path && openFilePanel({ id: `${component}:${active.path}`, component, title: `${active.name}: ${label}`, params: { path: active.path, workspacePid: pid } });
  return <div className="@container flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-3 border-b px-3 py-1 text-xs"><select aria-label="Module relationship type" value={mode} onChange={(e) => setMode(e.target.value as typeof mode)} className="h-7 rounded border bg-background"><option value="all">All relationships</option><option value="declared">Declared dependencies</option><option value="resolved">Import providers</option></select><Button size="xs" variant="ghost" disabled={query.isFetching} onClick={() => void query.refetch()}>Refresh</Button><span className="text-muted-foreground">{model.images.length} images</span>{query.data && <time className="text-muted-foreground">{new Date(query.data.capturedAt).toLocaleTimeString()}</time>}</div>
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.issues.map((issue) => <p role="alert" key={issue} className="px-3 py-1 text-xs text-destructive">{issue}</p>)}
    {query.data?.partial && <p role="status" className="px-3 py-2 text-xs text-muted-foreground">Partial capture: at most 512 declarations and 5,000 imports.</p>}
    {query.isPending ? <Loading /> : <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row"><div className="min-h-60 min-w-0 flex-1"><ArchiveGraph archive={model.archive} selected={index} select={(id) => { select(model.images[id].key); setFilter(''); }} /></div>
      {active && <aside aria-label="Module relationship details" className="flex min-h-0 max-h-[45%] flex-col border-t @[1000px]:max-h-none @[1000px]:w-96 @[1000px]:border-l @[1000px]:border-t-0"><div className="space-y-2 border-b p-3 text-xs"><h2 className="break-all font-mono">{active.path ?? active.name}</h2><select aria-label="Select related module" className="h-7 w-full rounded border bg-background" value={active.key} onChange={(e) => select(e.target.value)}>{model.images.map((image) => <option key={image.key} value={image.key}>{image.name}</option>)}</select>{active.declarations.map((declaration, i) => <p key={i} className="text-muted-foreground">{declaration}</p>)}
        {active.path && <div className="flex flex-wrap gap-1"><Button size="xs" variant="secondary" onClick={() => open('binaryLayout', 'Layout')}>Binary layout</Button><Button size="xs" variant="ghost" onClick={() => open('moduleExported', 'Exports')}>Exports</Button>{active.path !== params.path && <Button size="xs" variant="ghost" onClick={() => open('moduleGraph', 'Dependencies')}>Explore dependencies</Button>}</div>}
        <Input aria-label="Filter related imports" placeholder="Import name" className="h-7 text-xs" value={filter} onChange={(e) => setFilter(e.target.value)} /><p className="text-muted-foreground">{imports.length} imports from {query.data?.name}</p>
      </div><div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto"><div style={{ height: rows.getTotalSize(), position: 'relative' }}>{rows.getVirtualItems().map((row) => { const imp = imports[row.index]; return <button key={row.index} data-nav-index={row.index} title={`${imp.name}\nDeclared provider: ${imp.declared ?? 'unknown'}`} disabled={!imp.address} className="absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 disabled:text-muted-foreground" style={{ top: row.start, height: row.size }} onClick={() => openFilePanel({ id: `import_${imp.address}`, component: imp.type === 'function' ? 'disassembly' : 'memory', title: imp.name, params: { address: imp.address, name: imp.name, size: 256, workspacePid: pid } })}><div className="truncate font-mono">{imp.name}</div><div className="font-mono text-muted-foreground">{imp.address ?? 'Unresolved'}</div></button>; })}</div></div></aside>}
    </div>}
  </div>;
}
