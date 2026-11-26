import { useRef, useState } from 'react';
import { useQueries } from '@tanstack/react-query';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ChevronDown, ChevronRight, Braces, Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useFruityQuery } from '@/lib/queries';
import { useSession, Status } from '@/context/SessionContext';
import { useDock } from '@/context/DockContext';
import { useList } from '@/lib/use-list';
import type { ViewProps } from '@/lib/workspace';

export function FruityHierarchyTab({ params }: ViewProps<{ className?: string }>) {
  const [name, setName] = useState(params.className ?? ''), [root, setRoot] = useState(params.className ?? '');
  return <div className="@container flex h-full min-h-0 flex-col">
    <form className="flex min-h-10 shrink-0 items-center gap-2 border-b px-3 py-1" onSubmit={(event) => { event.preventDefault(); setRoot(name.trim()); }}>
      <Input aria-label="Class name" placeholder="Exact class name" className="h-7 max-w-sm text-xs" value={name} onChange={(event) => setName(event.target.value)} />
      <Button size="xs" variant="ghost" type="submit" disabled={!name.trim()}>Inspect class</Button>
    </form>
    {root ? <Ancestry key={root} root={root} /> : <p className="p-4 text-xs text-muted-foreground">Enter a class name to inspect its ancestry.</p>}
  </div>;
}

function Ancestry({ root }: { root: string }) {
  const { fruity, device, identifier, socket, status, pid } = useSession();
  const { openFilePanel } = useDock();
  const [requested, setRequested] = useState([root]), [expanded, setExpanded] = useState(() => new Set([root]));
  const [selected, select] = useState(root), [methodRequests, setMethodRequests] = useState(new Set<string>()), [protocolRequests, setProtocolRequests] = useState(new Set<string>());
  const [filter, setFilter] = useState('');
  const queries = useQueries({ queries: requested.map((name) => ({
    queryKey: ['fruity', 'hierarchy-node', name, device, identifier, socket?.id],
    queryFn: () => fruity!.hierarchy.inspect(name), enabled: !!fruity && status === Status.Ready, staleTime: Infinity, retry: false,
  })) });
  const byName = new Map(requested.map((name, index) => [name, queries[index]]));
  const rows: { name: string; cycle: boolean }[] = [];
  let next: string | undefined = root;
  const seen = new Set<string>();
  while (next) {
    const cycle = seen.has(next);
    rows.push({ name: next, cycle });
    if (cycle || !expanded.has(next)) break;
    seen.add(next);
    next = byName.get(next)?.data?.node.parent;
  }
  const active = rows.find((row) => row.name === selected && !row.cycle)?.name ?? root;
  const node = byName.get(active)?.data?.node;
  const methods = useFruityQuery(['hierarchy-methods', active], (api) => api.hierarchy.methods(active), { enabled: methodRequests.has(active), retry: false, gcTime: 300_000 });
  const protocols = useFruityQuery(['hierarchy-protocols', active], (api) => api.hierarchy.inspect(active, true), { enabled: protocolRequests.has(active), retry: false, gcTime: 300_000 });
  const host = useRef<HTMLDivElement>(null), methodHost = useRef<HTMLDivElement>(null);
  const keys = useList(host);
  const filtered = (methods.data ?? []).filter((method) => `${method.name} ${method.signature}`.toLowerCase().includes(filter.toLowerCase()));
  const methodRows = useVirtualizer({ count: filtered.length, getScrollElement: () => methodHost.current, estimateSize: () => 44, overscan: 6 });
  const methodKeys = useList(methodHost, { count: filtered.length, scroll: (index) => methodRows.scrollToIndex(index) });
  const toggle = (name: string) => {
    if (!expanded.has(name)) setRequested((old) => old.includes(name) ? old : [...old, name]);
    setExpanded((old) => { const result = new Set(old); if (result.has(name)) result.delete(name); else result.add(name); return result; });
  };
  return <div className="flex min-h-0 flex-1 flex-col @[700px]:flex-row">
    <div role="tree" aria-label="Objective-C ancestry" ref={host} {...keys} className="min-h-40 min-w-0 flex-1 overflow-auto" onKeyDown={(event) => {
      const target = (event.target as HTMLElement).closest<HTMLElement>('[data-nav-index]');
      const index = Number(target?.dataset.navIndex), row = rows[index];
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || !row) return;
      const query = byName.get(row.name), canExpand = !row.cycle && (!query?.data || !!query.data.node.parent);
      if (event.key === 'ArrowRight') { event.preventDefault(); if (canExpand && !expanded.has(row.name)) toggle(row.name); else host.current?.querySelector<HTMLElement>(`[data-nav-index="${index + 1}"]`)?.focus(); }
      else if (event.key === 'ArrowLeft') { event.preventDefault(); if (canExpand && expanded.has(row.name)) toggle(row.name); else host.current?.querySelector<HTMLElement>(`[data-nav-index="${index - 1}"]`)?.focus(); }
      else keys.onKeyDown(event);
    }}>
      {rows.map((row, index) => {
        const query = byName.get(row.name), isOpen = expanded.has(row.name) && !row.cycle;
        const canExpand = !row.cycle && (!query?.data || !!query.data.node.parent);
        return <div key={`${index}:${row.name}`} role="treeitem" data-nav-index={index} aria-level={index + 1} aria-label={row.name} aria-selected={active === row.name && !row.cycle} aria-expanded={canExpand ? isOpen : undefined} aria-busy={isOpen && query?.isFetching} onClick={() => { if (!row.cycle) { select(row.name); setFilter(''); } }} onDoubleClick={() => { if (canExpand) toggle(row.name); }} className="flex min-h-12 items-center gap-2 border-b border-border/30 pr-3 text-xs outline-none hover:bg-muted/40 aria-selected:bg-accent focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring" style={{ paddingLeft: 8 + index * 20 }}>
          {canExpand ? <button type="button" tabIndex={-1} aria-label={`${isOpen ? 'Collapse' : 'Expand'} ${row.name}`} className="flex size-6 shrink-0 items-center justify-center" onClick={(event) => { event.stopPropagation(); toggle(row.name); }}>{isOpen && query?.isFetching ? <Loader2 className="size-3.5 animate-spin" /> : isOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}</button> : <span className="size-6 shrink-0" />}
          <Braces className="size-4 shrink-0 text-muted-foreground" /><div className="min-w-0 flex-1"><div className="truncate font-mono">{row.name}</div><div className="truncate text-[11px] text-muted-foreground" title={query?.data?.node.owner}>{row.cycle ? 'Cycle in ancestry' : query?.error ? query.error.message : query?.data?.node.owner ?? 'Superclass'}</div></div>
          {query?.error && <Button size="xs" variant="ghost" disabled={query.isFetching} aria-label={`Retry ${row.name}`} onClick={(event) => { event.stopPropagation(); void query.refetch(); }}>Retry</Button>}
        </div>;
      })}
    </div>
    <aside aria-label="Class hierarchy details" className="flex min-h-0 max-h-[50%] flex-col border-t @[700px]:max-h-none @[700px]:w-80 @[700px]:shrink-0 @[700px]:border-l @[700px]:border-t-0">
      <div className="space-y-2 border-b p-3 text-xs"><h2 className="break-all font-mono">{active}</h2>{node?.owner && <p className="break-all text-muted-foreground">{node.owner}</p>}
        <div className="flex flex-wrap gap-1"><Button size="xs" variant="secondary" onClick={() => openFilePanel({ id: `class_${active}`, component: 'classDetail', title: active, params: { className: active, workspacePid: pid } })}>Methods and hooks</Button>
          <Button size="xs" variant="ghost" disabled={methods.isFetching || !!methods.data} onClick={() => { setMethodRequests((old) => new Set(old).add(active)); if (methods.error) void methods.refetch(); }}>{methods.isFetching && <Loader2 className="animate-spin" />}{methods.error ? 'Retry methods' : 'Load methods'}</Button>
          <Button size="xs" variant="ghost" disabled={protocols.isFetching || !!protocols.data} onClick={() => { setProtocolRequests((old) => new Set(old).add(active)); if (protocols.error) void protocols.refetch(); }}>{protocols.isFetching && <Loader2 className="animate-spin" />}{protocols.error ? 'Retry protocols' : 'Load protocols'}</Button>
        </div>
        {protocols.error && <p role="alert" className="text-destructive">{protocols.error.message}</p>}
        {protocols.data && <div className="max-h-32 overflow-auto text-muted-foreground">{protocols.data.node.contracts.length ? protocols.data.node.contracts.map((name) => <p key={name} className="break-all font-mono">{name}</p>) : 'No declared protocols'}{protocols.data.partial && <p role="status">First 128 protocols shown.</p>}</div>}
        {methods.data && <><Input aria-label="Filter declared methods" placeholder="Declared methods" className="h-7 text-xs" value={filter} onChange={(event) => setFilter(event.target.value)} /><p className="text-muted-foreground">{filtered.length} methods (first 2,000)</p></>}
        {methods.error && <p role="alert" className="text-destructive">{methods.error.message}</p>}
      </div>
      <div ref={methodHost} {...methodKeys} className="min-h-0 flex-1 overflow-auto">{<div style={{ height: methodRows.getTotalSize(), position: "relative" }}>{methodRows.getVirtualItems().map((row) => { const method = filtered[row.index]; return <button key={method.name} data-nav-index={row.index} style={{ position: "absolute", top: row.start, height: row.size }} title={method.signature} disabled={!method.address} className="block w-full border-b border-border/30 px-3 py-2 text-left text-xs hover:bg-muted/40" onClick={() => method.address && openFilePanel({ id: `disassembly_${method.address}`, component: 'disassembly', title: method.name, params: { address: method.address, name: method.name, workspacePid: pid } })}><div className="truncate font-mono">{method.name}</div><div className="truncate text-muted-foreground">{method.overrides ? 'Inherited signature: ' : ''}{method.signature}</div></button>; })}</div>}</div>
    </aside>
  </div>;
}
