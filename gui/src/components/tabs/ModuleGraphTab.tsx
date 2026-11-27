import { useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useQueries } from '@tanstack/react-query';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ChevronRight, ChevronDown, Loader2, Package, RotateCcw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { ModuleNetwork } from '@/components/shared/ModuleNetwork';
import { graph } from '@/lib/module-graph';
import type { LinkCapture } from '@agent/common/symbol';
import { Input } from '@/components/ui/input';
import { useDock } from '@/context/DockContext';
import { Platform, Status, useSession } from '@/context/SessionContext';
import { useList } from '@/lib/use-list';
import { children, tree, type Mode, type Row } from '@/lib/module-tree';
import type { ViewProps } from '@/lib/workspace';

export function ModuleGraphTab({ params }: ViewProps<{ path: string }>) {
  return <Dependencies key={params.path} path={params.path} />;
}

function Dependencies({ path }: { path: string }) {
  const { platform, fruity, droid, pid, device, identifier, socket, status } = useSession();
  const api = platform === Platform.Droid ? droid : fruity;
  const { openFilePanel } = useDock();
  const root = JSON.stringify([path]);
  const [view, setView] = useState<'tree' | 'graph'>('tree');
  const [graphSelection, selectGraph] = useState(path);
  const [mode, setMode] = useState<Mode>('declared');
  const [selected, select] = useState(root), [filter, setFilter] = useState('');
  const [expanded, setExpanded] = useState(() => new Set([root]));
  const [requested, setRequested] = useState([path]);
  const queries = useQueries({ queries: requested.map((name) => ({
    queryKey: [platform === Platform.Droid ? 'droid' : 'fruity', 'module-links', name, device, identifier, socket?.id],
    queryFn: () => api!.symbol.links(name),
    enabled: !!api && status === Status.Ready,
    staleTime: Infinity,
    retry: false,
  })) });
  const previous = useRef(new Map<string, LinkCapture>());
  const next = new Map(queries.flatMap((query, index) => query.data ? [[requested[index], query.data] as const] : []));
  if (next.size !== previous.current.size || [...next].some(([name, data]) => previous.current.get(name) !== data)) previous.current = next;
  const captures = previous.current;
  const network = useMemo(() => graph(path, captures, mode), [path, captures, mode]);
  const byPath = new Map(requested.map((name, index) => [name, queries[index]]));
  const items = tree(path, captures, expanded, mode);
  const current = view === 'graph' ? network.items.find(item => item.key === graphSelection) ?? network.items[0] : undefined;
  const active: Row = current ? { ...current, id: current.key, depth: 0, cycle: false } : items.find((item) => item.id === selected) ?? items[0];
  const detail = byPath.get(active.path ?? active.from ?? path);
  const source = view === 'graph' && active.path ? captures.get(active.path) : active.from ? captures.get(active.from) : captures.get(path);
  const imports = (view === 'graph' && active.path ? source?.imports ?? [] : active.from ? active.imports : source?.imports ?? []).filter((imp) => imp.name.toLowerCase().includes(filter.toLowerCase()));
  const host = useRef<HTMLDivElement>(null), symbolHost = useRef<HTMLDivElement>(null);
  const rows = useVirtualizer({ count: items.length, getScrollElement: () => host.current, estimateSize: () => 48, overscan: 8 });
  const keys = useList(host, { count: items.length, scroll: (index) => rows.scrollToIndex(index) });
  const symbols = useVirtualizer({ count: imports.length, getScrollElement: () => symbolHost.current, estimateSize: () => 44, overscan: 5 });
  const symbolKeys = useList(symbolHost, { count: imports.length, scroll: (index) => symbols.scrollToIndex(index) });
  const expandable = (item: Row) => !!item.path && !item.cycle && (!captures.has(item.path) || children(captures.get(item.path)!, mode).length > 0);
  const toggle = (item: Row) => {
    if (!expandable(item)) return;
    if (!expanded.has(item.id) && item.path) setRequested((old) => old.includes(item.path!) ? old : [...old, item.path!]);
    setExpanded((old) => { const next = new Set(old); if (next.has(item.id)) next.delete(item.id); else next.add(item.id); return next; });
  };
  const focus = (index: number) => {
    if (index < 0) return;
    rows.scrollToIndex(index);
    requestAnimationFrame(() => host.current?.querySelector<HTMLElement>(`[data-nav-index="${index}"]`)?.focus());
  };
  const keyboard = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const row = (event.target as HTMLElement).closest<HTMLElement>('[data-nav-index]');
    const index = Number(row?.dataset.navIndex), item = items[index];
    if (item && event.key === 'ArrowRight') {
      event.preventDefault();
      if (!expanded.has(item.id)) toggle(item);
      else if (items[index + 1]?.parent === item.id) focus(index + 1);
    } else if (item && event.key === 'ArrowLeft') {
      event.preventDefault();
      if (expanded.has(item.id) && expandable(item)) toggle(item);
      else focus(items.findIndex((candidate) => candidate.id === item.parent));
    } else keys.onKeyDown(event);
  };
  const open = (component: string, label: string) => active.path && openFilePanel({ id: `${component}:${active.path}`, component, title: `${active.name}: ${label}`, params: { path: active.path, workspacePid: pid } });
  const capture = active.path ? captures.get(active.path) : undefined;
  const issues = useMemo(() => capture?.issues ?? [], [capture]);
  return <div className="@container flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1 text-xs">
      <div role="group" aria-label="Dependency view">
        <Button size="xs" variant={view === 'tree' ? 'secondary' : 'ghost'} aria-pressed={view === 'tree'} onClick={() => setView('tree')}>Tree</Button>
        <Button size="xs" variant={view === 'graph' ? 'secondary' : 'ghost'} aria-pressed={view === 'graph'} onClick={() => { if (view === 'tree') selectGraph(active.key); setView('graph'); }}>Graph</Button>
      </div>
      <select aria-label="Module relationship type" value={mode} onChange={(event) => setMode(event.target.value as Mode)} className="h-7 rounded border bg-background"><option value="declared">Declared dependencies</option><option value="resolved">Import providers</option><option value="all">All relationships</option></select>
      {view === 'tree' && <Button size="xs" variant="ghost" onClick={() => { setExpanded(new Set([root])); select(root); }}>Collapse branches</Button>}
      <span className="text-muted-foreground">{captures.size} modules inspected</span>
      <Button size="icon-xs" variant="ghost" aria-label="Refresh selected branch" title="Refresh selected branch" disabled={!detail || detail.isFetching || status !== Status.Ready} onClick={() => void detail?.refetch()}><RotateCcw className={detail?.isFetching ? 'animate-spin' : ''} /></Button>
    </div>
    <div className={`flex min-h-0 flex-1 flex-col ${view === 'graph' ? '@[1000px]:flex-row' : '@[700px]:flex-row'}`}>
      {view === 'graph' ? <ModuleNetwork data={network} selected={active.key} select={key => { selectGraph(key); setFilter(''); }} /> : <div ref={host} role="tree" aria-label="Module dependencies" {...keys} onKeyDown={keyboard} className="min-h-48 min-w-0 flex-1 overflow-auto">
        <div style={{ height: rows.getTotalSize(), position: 'relative' }}>{rows.getVirtualItems().map((row) => {
          const item = items[row.index], query = item.path ? byPath.get(item.path) : undefined;
          const isOpen = expanded.has(item.id), canExpand = expandable(item);
          return <div key={item.id} role="treeitem" data-nav-index={row.index} aria-level={item.depth + 1} aria-selected={active.id === item.id} aria-expanded={canExpand ? isOpen : undefined} aria-busy={isOpen && query?.isFetching} aria-label={item.name} onClick={() => { select(item.id); setFilter(''); }} onDoubleClick={() => toggle(item)} title={item.path ?? item.key} className="absolute inset-x-0 flex items-center gap-2 border-b border-border/30 pr-3 text-xs outline-none hover:bg-muted/40 aria-selected:bg-accent focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring" style={{ top: row.start, height: row.size, paddingLeft: 8 + item.depth * 20 }}>
            {canExpand ? <button type="button" tabIndex={-1} className="flex size-6 shrink-0 items-center justify-center rounded hover:bg-muted" aria-label={`${isOpen ? 'Collapse' : 'Expand'} ${item.name}`} onClick={(event) => { event.stopPropagation(); toggle(item); }}>{isOpen && query?.isFetching ? <Loader2 className="size-3.5 animate-spin" /> : isOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}</button> : <span className="size-6 shrink-0" />}
            <Package className="size-4 shrink-0 text-muted-foreground" /><div className="min-w-0 flex-1"><div className="truncate font-medium">{item.name}</div><div className="truncate text-[11px] text-muted-foreground">{item.cycle ? 'Cycle in this branch' : !item.path ? 'Not resolved to a loaded module' : query?.error ? query.error.message : item.declarations.length ? item.declarations.join(', ') : item.path}</div></div>
            {item.imports.length > 0 && <span className="shrink-0 text-[11px] text-muted-foreground">{item.imports.length} imports</span>}
            {isOpen && query?.error && <Button size="xs" variant="ghost" aria-label={`Retry ${item.name}`} disabled={query.isFetching} onClick={(event) => { event.stopPropagation(); void query.refetch(); }}>Retry</Button>}
          </div>;
        })}</div>
      </div>}
      <aside aria-label="Module relationship details" className={`flex min-h-0 max-h-[45%] flex-col border-t ${view === 'graph' ? '@[1000px]:max-h-none @[1000px]:w-80 @[1000px]:shrink-0 @[1000px]:border-l @[1000px]:border-t-0' : '@[700px]:max-h-none @[700px]:w-80 @[700px]:shrink-0 @[700px]:border-l @[700px]:border-t-0'}`}>
        <div className="space-y-2 border-b p-3 text-xs"><h2 className="break-all font-mono">{active.path ?? active.key}</h2>{active.declarations.map((declaration, index) => <p key={index} className="break-all text-muted-foreground">{declaration}</p>)}
          {active.path && <div className="flex flex-wrap gap-1"><Button size="xs" variant="secondary" onClick={() => open('binaryLayout', 'Layout')}>Binary layout</Button><Button size="xs" variant="ghost" onClick={() => open('moduleExported', 'Exports')}>Exports</Button></div>}
          {view === 'graph' && <div className="space-y-1"><p className="text-muted-foreground">Referenced by inspected modules</p>
            {network.archive.nodes[network.items.findIndex(item => item.key === active.key)]?.incoming.map(id => <Button key={id} size="xs" variant="ghost" className="max-w-full" title={network.items[id].path ?? network.items[id].key} onClick={() => { selectGraph(network.items[id].key); setFilter(''); }}>{network.items[id].name}</Button>)}
          </div>}
          {view === 'graph' && active.path && !capture && <Button size="xs" variant="secondary" disabled={detail?.isFetching || status !== Status.Ready} onClick={() => {
            if (detail?.error) void detail.refetch();
            else setRequested(old => old.includes(active.path!) ? old : [...old, active.path!]);
          }}>{detail?.isFetching ? 'Loading dependencies…' : detail?.error ? 'Retry dependencies' : 'Load dependencies'}</Button>}
          {view === 'graph' && detail?.error && <p role="alert" className="text-destructive">{detail.error.message}</p>}
          {issues.map((issue, index) => <p key={index} role="alert" className="text-destructive">{issue}</p>)}
          {capture?.partial && <p role="status" className="text-muted-foreground">Partial branch: at most 512 declarations and 5,000 imports.</p>}
          <Input aria-label="Filter related imports" placeholder="Import name" className="h-7 text-xs" value={filter} onChange={(event) => setFilter(event.target.value)} /><p className="text-muted-foreground">{view === 'graph' && active.path && !capture ? 'Load dependencies to inspect this module’s imports' : `${imports.length} imports from ${source?.name ?? active.from ?? active.name}`}</p>
        </div>
        <div ref={symbolHost} {...symbolKeys} className="min-h-0 flex-1 overflow-auto"><div style={{ height: symbols.getTotalSize(), position: 'relative' }}>{symbols.getVirtualItems().map((row) => { const imp = imports[row.index]; return <button key={row.index} data-nav-index={row.index} title={`${imp.name}\nDeclared provider: ${imp.declared ?? 'unknown'}`} disabled={!imp.address} className="absolute inset-x-0 border-b border-border/30 px-3 text-left text-xs hover:bg-muted/40 disabled:text-muted-foreground" style={{ top: row.start, height: row.size }} onClick={() => openFilePanel({ id: `import_${imp.address}`, component: imp.type === 'function' ? 'disassembly' : 'memory', title: imp.name, params: { address: imp.address, name: imp.name, size: 256, workspacePid: pid } })}><div className="truncate font-mono">{imp.name}</div><div className="font-mono text-muted-foreground">{imp.address ?? 'Unresolved'}</div></button>; })}</div></div>
      </aside>
    </div>
  </div>;
}
