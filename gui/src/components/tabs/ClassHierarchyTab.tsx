import { FruityHierarchyTab } from './FruityHierarchyTab';
import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Checkbox } from '@/components/ui/checkbox';
import { Loading } from '@/components/shared/Loading';
import { ArchiveGraph } from '@/components/shared/ArchiveGraph';
import { usePlatformQuery } from '@/lib/queries';
import { useDock } from '@/context/DockContext';
import { Platform, useSession } from '@/context/SessionContext';
import { graph } from '@/lib/class-graph';
import { useList } from '@/lib/use-list';
import type { ViewProps } from '@/lib/workspace';

export function ClassHierarchyTab(props: ViewProps<{ className?: string }>) {
  const { platform } = useSession();
  return platform === Platform.Fruity ? <FruityHierarchyTab key={props.params.className ?? ''} {...props} /> : <HierarchyGraph {...props} />;
}

function HierarchyGraph({ params }: ViewProps<{ className?: string }>) {
  const { platform, pid } = useSession(), { openFilePanel } = useDock();
  const [filter, setFilter] = useState(params.className ?? ''), [term, setTerm] = useState(params.className ?? '');
  const [selected, select] = useState(''), [contracts, setContracts] = useState(false), [methodFilter, setMethodFilter] = useState('');
  const host = useRef<HTMLDivElement>(null);
  const query = usePlatformQuery(['hierarchy', term], (api) => api.hierarchy.capture(term), { retry: false });
  const items = useMemo(() => (query.data?.nodes ?? []).filter((item) => contracts || item.kind === 'class'), [query.data, contracts]);
  const model = useMemo(() => graph(query.data?.nodes ?? [], contracts), [query.data, contracts]);
  const active = items.find((item) => item.id === selected) ?? items.find((item) => item.name === params.className) ?? items[0];
  const index = active ? items.indexOf(active) : 0;
  const methods = usePlatformQuery(['hierarchy-methods', active?.id ?? ''], (api) => api.hierarchy.methods(active!.id), { enabled: !!active && active.kind !== 'protocol', retry: false });
  const filtered = (methods.data ?? []).filter((item) => `${item.name} ${item.signature}`.toLowerCase().includes(methodFilter.toLowerCase()));
  const rows = useVirtualizer({ count: filtered.length, getScrollElement: () => host.current, estimateSize: () => 46, overscan: 5 });
  const keys = useList(host, { count: filtered.length, scroll: (i) => rows.scrollToIndex(i) });
  const openClass = () => active && openFilePanel({ id: `class_${active.name}`, component: 'classDetail', title: active.name, params: { className: active.name, workspacePid: pid } });
  return <div className="@container flex h-full min-h-0 flex-col">
    <form className="flex min-h-10 shrink-0 flex-wrap items-center gap-3 border-b px-3 py-1" onSubmit={(e) => { e.preventDefault(); select(''); if (term === filter) void query.refetch(); else setTerm(filter); }}>
      <Input aria-label="Class hierarchy filter" placeholder="Class or package name" value={filter} onChange={(e) => setFilter(e.target.value)} className="h-7 max-w-xs text-xs" />
      <Button size="xs" variant="ghost" type="submit" disabled={query.isFetching}><RefreshCw className={query.isFetching ? 'animate-spin' : ''} />Load hierarchy</Button>
      <label className="flex items-center gap-2 text-xs"><Checkbox checked={contracts} onCheckedChange={(value) => setContracts(!!value)} />Protocols / interfaces</label>
      {query.data && <time className="text-xs text-muted-foreground">{new Date(query.data.capturedAt).toLocaleTimeString()}</time>}
    </form>
    {query.error && <p role="alert" className="p-3 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.partial && <p role="status" className="border-b px-3 py-2 text-xs text-muted-foreground">Partial capture. Narrow the class filter to inspect more matches.</p>}
    {query.data?.issues.map((issue, i) => <p key={i} role="alert" className="px-3 text-xs text-destructive">{issue}</p>)}
    {query.isPending ? <Loading /> : !items.length ? <p className="p-3 text-xs text-muted-foreground">No matching classes</p> : <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row">
      <div className="min-h-60 min-w-0 flex-1"><ArchiveGraph archive={model} selected={index} select={(id) => { select(items[id].id); setMethodFilter(''); }} /></div>
      {active && <aside aria-label="Class hierarchy details" className="flex min-h-0 max-h-[45%] flex-col border-t @[1000px]:max-h-none @[1000px]:w-96 @[1000px]:border-l @[1000px]:border-t-0">
        <div className="space-y-2 border-b p-3 text-xs"><h2 className="break-all font-mono">{active.name}</h2><p className="break-all text-muted-foreground">{active.owner}</p>
          <select aria-label="Select captured class" value={active.id} onChange={(e) => select(e.target.value)} className="h-7 w-full rounded border bg-background">{items.map((item) => <option key={item.id} value={item.id}>{item.name} ({item.owner || item.kind})</option>)}</select>
          {platform !== Platform.Droid && active.kind === 'class' && <Button size="xs" variant="secondary" onClick={openClass}>Methods and hooks</Button>}
          <Input aria-label="Filter declared methods" placeholder="Declared methods" value={methodFilter} onChange={(e) => setMethodFilter(e.target.value)} className="h-7 text-xs" />
          <p className="text-muted-foreground">{filtered.length} methods (first 2,000); {methods.data?.filter((m) => m.overrides).length ?? 0} inherited signatures</p>
        </div>
        {methods.error && <p role="alert" className="p-3 text-xs text-destructive">{methods.error.message}</p>}
        <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto">{methods.isFetching ? <Loading /> : <div style={{ height: rows.getTotalSize(), position: 'relative' }}>{rows.getVirtualItems().map((row) => { const method = filtered[row.index]; return <button key={row.key} data-nav-index={row.index} title={method.signature} className="absolute inset-x-0 border-b border-border/40 px-3 text-left text-xs hover:bg-muted/40" style={{ top: row.start, height: row.size }} onClick={() => method.address && openFilePanel({ id: `disassembly_${method.address}`, component: 'disassembly', title: method.name, params: { address: method.address, name: method.name, workspacePid: pid } })}><div className="truncate font-mono">{method.name}</div><div className="truncate text-muted-foreground">{method.overrides ? 'Inherited signature: ' : ''}{method.signature}</div></button>; })}</div>}</div>
      </aside>}
    </div>}
  </div>;
}
