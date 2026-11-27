import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ChevronDown, ChevronRight, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useFruityQuery } from '@/lib/queries';
import { useDock } from '@/context/DockContext';
import { useList } from '@/lib/use-list';
import { index, rows, type Tree } from '@/lib/class-tree';
import type { ViewProps } from '@/lib/workspace';

const empty: Tree = { names: [], parents: [] };

export function FruityHierarchyTab({ params }: ViewProps<{ className?: string }>) {
  const [filter, setFilter] = useState(params.className ?? '');
  const [expanded, setExpanded] = useState(new Set<number>());
  const { openFilePanel } = useDock();
  const query = useFruityQuery(['class-tree'], api => api.classdump.inheritance(), { retry: false });
  const data = query.data ?? empty;
  const links = useMemo(() => index(data), [data]);
  const visible = useMemo(() => rows(data, links, expanded, filter), [data, links, expanded, filter]);
  const host = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: visible.rows.length, getScrollElement: () => host.current, estimateSize: () => 32, overscan: 8 });
  const keys = useList(host, { count: visible.rows.length, scroll: i => virtual.scrollToIndex(i) });
  const toggle = (id: number) => setExpanded(old => { const next = new Set(old); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  const open = (id: number) => { const name = data.names[id]; openFilePanel({ id: `class_${name}`, component: 'classDetail', title: name, params: { className: name } }); };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 items-center gap-2 border-b p-2">
      <Input aria-label="Filter class tree" placeholder="Filter classes" value={filter} onChange={event => setFilter(event.target.value)} className="h-8 max-w-sm" />
      <span role="status" className="text-xs text-muted-foreground">{filter.trim() ? `${visible.matches} matches / ` : ''}{data.names.length} classes</span>
      <Button size="icon-sm" variant="ghost" aria-label="Refresh class tree" disabled={query.isFetching} onClick={() => { setExpanded(new Set()); void query.refetch(); }}><RefreshCw /></Button>
    </div>
    {query.isPending && <p className="p-3 text-sm">Loading classes…</p>}
    {query.error && <p role="alert" className="p-3 text-sm text-destructive">{query.error.message}</p>}
    {!query.isPending && !query.error && !visible.rows.length && <p className="p-3 text-sm text-muted-foreground">No matching classes</p>}
    <div ref={host} role="tree" aria-label="Objective-C class tree" {...keys} className="min-h-0 flex-1 overflow-auto">
      <div style={{ height: virtual.getTotalSize(), position: 'relative' }}>
        {virtual.getVirtualItems().map(item => {
          const { id, depth } = visible.rows[item.index];
          const branch = links.first[id] !== -1;
          const isOpen = !!filter.trim() || expanded.has(id);
          return <div key={id} role="treeitem" aria-label={data.names[id]} aria-level={depth + 1} aria-expanded={branch ? isOpen : undefined} data-nav-index={item.index} tabIndex={-1} className="absolute inset-x-0 flex items-center gap-1 border-b border-border/40 pr-2 text-sm outline-none hover:bg-accent/50 focus-visible:bg-accent focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring" style={{ top: item.start, height: item.size, paddingLeft: 8 + Math.min(depth, 30) * 18 }} onClick={() => branch ? toggle(id) : open(id)} onKeyDown={event => { if (event.key === 'Enter') { event.preventDefault(); event.stopPropagation(); open(id); } }}>
            {branch ? <span className="size-4 shrink-0">{isOpen ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}</span> : <span className="size-4 shrink-0" />}
            <button tabIndex={-1} className="truncate text-left font-mono hover:underline" title={`Open ${data.names[id]}`} onClick={event => { event.stopPropagation(); open(id); }}>{data.names[id]}</button>
          </div>;
        })}
      </div>
    </div>
  </div>;
}
