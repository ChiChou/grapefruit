import { useEffect, useId, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import type { graph as model } from '@/lib/module-graph';
import type { layout } from '@/lib/archive-graph';

type Graph = ReturnType<typeof layout>;
export function ModuleNetwork({ data, selected, select }: {
  data: ReturnType<typeof model>;
  selected: string;
  select: (key: string) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const worker = useRef<Worker | null>(null);
  const request = useRef(0);
  const source = useRef(data);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(true);
  const [view, setView] = useState({ x: 20, y: 20, scale: 1 });
  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null);
  const moved = useRef(false);
  const marker = useId().replace(/:/g, '');
  useEffect(() => {
    const instance = new Worker(new URL('../../lib/archive-graph.worker.ts', import.meta.url), { type: 'module' });
    worker.current = instance;
    instance.onmessage = (event: MessageEvent<{ request: number; graph?: Graph; error?: string }>) => {
      if (event.data.request !== request.current) return;
      setBusy(false);
      if (!event.data.graph) { setError(event.data.error ?? 'Layout failed'); return; }
      const next = event.data.graph;
      if (host.current) {
        const { clientWidth: width, clientHeight: height } = host.current;
        const scale = Math.max(0.05, Math.min(1, (width - 40) / next.width, (height - 40) / next.height));
        setView({ scale, x: (width - next.width * scale) / 2, y: (height - next.height * scale) / 2 });
      }
      setGraph(next);
    };
    instance.onerror = () => { setBusy(false); setError('Unable to lay out dependencies. Switch to Tree to continue.'); };
    return () => { instance.terminate(); worker.current = null; };
  }, []);
  useEffect(() => {
    source.current = data;
    setBusy(true); setError('');
    worker.current?.postMessage({ request: ++request.current, archive: data.archive, ids: data.items.map((_, id) => id) });
  }, [data]);
  const fit = () => {
    if (!host.current || !graph) return;
    const { clientWidth: width, clientHeight: height } = host.current;
    const scale = Math.max(0.05, Math.min(1, (width - 40) / graph.width, (height - 40) / graph.height));
    setView({ scale, x: (width - graph.width * scale) / 2, y: (height - graph.height * scale) / 2 });
  };
  const zoom = (factor: number) => setView(old => {
    const scale = Math.max(0.05, Math.min(4, old.scale * factor));
    const x = (host.current?.clientWidth ?? 600) / 2, y = (host.current?.clientHeight ?? 400) / 2;
    return { scale, x: x - (x - old.x) * scale / old.scale, y: y - (y - old.y) * scale / old.scale };
  });
  const ready = !busy && graph && source.current === data;
  return <section aria-label="Dependency graph" className="flex min-h-48 min-w-0 flex-1 flex-col">
    <div className="flex flex-wrap items-center gap-2 border-b px-2 py-1 text-xs">
      <Button size="xs" variant="ghost" onClick={fit} disabled={!ready}>Fit graph</Button>
      <Button size="xs" variant="ghost" aria-label="Zoom out dependencies" onClick={() => zoom(0.8)}>−</Button>
      <span>{Math.round(view.scale * 100)}%</span>
      <Button size="xs" variant="ghost" aria-label="Zoom in dependencies" onClick={() => zoom(1.25)}>+</Button>
      <span className="text-muted-foreground">{data.items.length} modules / {data.archive.edges} relationships</span>
      {busy && <span role="status">Laying out…</span>}
    </div>
    {error && <p role="alert" className="p-2 text-xs text-destructive">{error}</p>}
    {data.omitted > 0 && <p role="status" className="p-2 text-xs">Graph limit reached. {data.omitted} relationships omitted; use the tree to explore further.</p>}
    <div ref={host} className="min-h-0 flex-1 overflow-hidden touch-none bg-muted/10"
      onPointerDown={e => { if (e.button !== 0) return; moved.current = false; drag.current = { x: e.clientX, y: e.clientY, moved: false }; }}
      onPointerMove={e => {
        const old = drag.current;
        if (!old) return;
        const dx = e.clientX - old.x, dy = e.clientY - old.y;
        if (!old.moved && Math.abs(dx) + Math.abs(dy) < 4) return;
        e.currentTarget.setPointerCapture(e.pointerId); moved.current = true;
        setView(v => ({ ...v, x: v.x + dx, y: v.y + dy }));
        drag.current = { x: e.clientX, y: e.clientY, moved: true };
      }}
      onPointerUp={e => { drag.current = null; if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId); }}
      onPointerCancel={() => { drag.current = null; }} onLostPointerCapture={() => { drag.current = null; }}>
      <svg role="group" aria-label="Dependency connections" tabIndex={0} className="h-full w-full outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
        onKeyDown={e => {
          if (e.ctrlKey || e.metaKey || e.altKey) return;
          const delta: Record<string, [number, number]> = { ArrowLeft: [40, 0], ArrowRight: [-40, 0], ArrowUp: [0, 40], ArrowDown: [0, -40] };
          if (delta[e.key]) { e.preventDefault(); const [x, y] = delta[e.key]; setView(v => ({ ...v, x: v.x + x, y: v.y + y })); }
          else if (['+', '=', '-', '0'].includes(e.key)) { e.preventDefault(); if (e.key === '0') fit(); else zoom(e.key === '-' ? 0.8 : 1.25); }
        }}>
        <defs><marker id={marker} markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M 0 0 L 8 4 L 0 8 z" fill="context-stroke" /></marker></defs>
        {ready && <g transform={`translate(${view.x} ${view.y}) scale(${view.scale})`}>
          {graph.edges.map(edge => <g key={`${edge.from}:${edge.to}`} data-dependency-edge>
            <title>{`${data.items[edge.from]?.name ?? `Module ${edge.from}`} depends on ${data.items[edge.to]?.name ?? `Module ${edge.to}`}: ${edge.labels.join(', ')}${edge.cycle ? ' (cycle)' : ''}`}</title>
            <path d={edge.points.map((p, i) => `${i ? 'L' : 'M'} ${p.x} ${p.y}`).join(' ')} fill="none" className={edge.cycle ? 'stroke-amber-600 dark:stroke-amber-400' : 'stroke-muted-foreground'} strokeWidth={1.5} strokeDasharray={edge.cycle ? '5 3' : undefined} markerEnd={`url(#${marker})`} />
          </g>)}
          {graph.nodes.map(node => {
            const item = data.items[node.id], active = item.key === selected;
            return <g key={item.key} role="button" tabIndex={0} aria-label={`Module ${item.path ?? item.key}`} aria-pressed={active}
              transform={`translate(${node.x - 95} ${node.y - 31})`} className="cursor-pointer outline-none focus-visible:[&>rect]:stroke-primary"
              onClick={() => { if (!moved.current) select(item.key); }}
              onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(item.key); } }}>
              <title>{item.path ?? item.key}</title>
              <rect width={190} height={62} rx={5} className={`fill-background ${active ? 'stroke-amber-600 dark:stroke-amber-400' : 'stroke-muted-foreground'}`} strokeWidth={active ? 2.5 : 1} />
              <text x={10} y={24} className="fill-foreground font-mono text-xs">{item.name.length > 25 ? item.name.slice(0, 24) + '…' : item.name}</text>
              <text x={10} y={45} className="fill-muted-foreground text-[11px]">{data.archive.nodes[node.id].summary}</text>
            </g>;
          })}
        </g>}
      </svg>
    </div>
    <p className="border-t px-2 py-1 text-xs text-muted-foreground">Select a module, then Load dependencies. Drag to pan; arrow keys pan, +/− zoom, 0 fits. Dashed edges mark cycles.</p>
  </section>;
}
