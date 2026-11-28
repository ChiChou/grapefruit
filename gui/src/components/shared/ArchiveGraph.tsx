import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Expand, Focus, Loader2, Minus, Plus, Scan, Undo2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { expand, limit, neighbors } from "@/lib/archive-graph";
import type { layout } from "@/lib/archive-graph";
import type { Archive } from "@/lib/keyed-archive";

type Graph = ReturnType<typeof layout>;
type View = { x: number; y: number; scale: number };
type Snapshot = { ids: number[]; classes: boolean; view: View; selected: number; size: { width: number; height: number } };
const empty: Graph = { width: 1, height: 1, omitted: 0, nodes: [], edges: [] };
const caption = (text: string, max = 27) => text.length > max ? `${text.slice(0, max - 1)}…` : text;

export function ArchiveGraph({ archive, selected, select, semantic = false }: {
  archive: Archive;
  semantic?: boolean;
  selected: number;
  select: (id: number) => void;
}) {
  const [classes, setClasses] = useState(false);
  const hasMetadata = useMemo(() => archive.nodes.some((node) => node.type.startsWith("Class /")), [archive]);
  const [state, setState] = useState(() => ({ archive, ids: semantic ? archive.nodes.slice(0, limit).map((node) => node.id) : expand(archive, [selected], selected, false) }));
  if (state.archive !== archive) setState({ archive, ids: expand(archive, [selected], selected, classes) });
  else if (!state.ids.includes(selected) && state.ids.length < limit && archive.nodes[selected]) {
    setState({ archive, ids: [...state.ids, selected] });
  }
  const selectedClass = archive.nodes[selected]?.type.startsWith("Class /") ? selected : -1;
  const ids = useMemo(() => state.ids.filter((id) => id === selectedClass || classes || !archive.nodes[id]?.type.startsWith("Class /")), [state.ids, selectedClass, archive, classes]);
  const [graph, setGraph] = useState<Graph>(empty);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [history, setHistory] = useState<Snapshot[]>([]);
  const [view, setView] = useState<View>({ x: 0, y: 0, scale: 1 });
  const host = useRef<HTMLDivElement>(null);
  const worker = useRef<Worker | null>(null);
  const request = useRef(0);
  const live = useRef({ selected, graph, view, archive });
  live.current = { selected, graph, view, archive };
  const size = useRef({ width: 600, height: 400 });
  const previous = useRef<Archive | null>(null);
  const restore = useRef<Snapshot | null>(null);
  const fitNext = useRef(true);
  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null);
  const moved = useRef(false);
  const marker = useId().replace(/:/g, "");

  const fitted = useCallback((data: Graph): View => {
    const { width } = size.current;
    const height = Math.max(1, size.current.height - 48);
    const scale = Math.min(1, Math.max(0.05, (width - 32) / data.width), Math.max(0.05, (height - 32) / data.height));
    return { scale, x: (width - data.width * scale) / 2, y: (height - data.height * scale) / 2 };
  }, []);
  useEffect(() => {
    const instance = new Worker(new URL("../../lib/archive-graph.worker.ts", import.meta.url), { type: "module" });
    worker.current = instance;
    instance.onmessage = (event: MessageEvent<{ request: number; graph?: Graph; error?: string }>) => {
      if (event.data.request !== request.current) return;
      setBusy(false);
      if (!event.data.graph) { setError(event.data.error ?? "Graph layout failed"); return; }
      const next = event.data.graph;
      const current = live.current;
      if (restore.current) {
        const saved = restore.current;
        setView({ ...saved.view, x: saved.view.x + (size.current.width - saved.size.width) / 2, y: saved.view.y + (size.current.height - saved.size.height) / 2 });
        restore.current = null;
      } else if (fitNext.current) setView(fitted(next));
      else {
        const before = current.graph.nodes.find((node) => node.id === current.selected);
        const after = next.nodes.find((node) => node.id === current.selected);
        if (before && after) setView((old) => ({ ...old, x: old.x + (before.x - after.x) * old.scale, y: old.y + (before.y - after.y) * old.scale }));
        else if (after) setView((old) => ({ ...old, x: size.current.width / 2 - after.x * old.scale, y: size.current.height / 2 - after.y * old.scale }));
      }
      fitNext.current = false;
      setGraph(next);
    };
    instance.onerror = () => { setBusy(false); setError("Unable to lay out this graph."); };
    return () => { instance.terminate(); worker.current = null; };
  }, [fitted]);
  useEffect(() => {
    if (previous.current !== archive) {
      previous.current = archive;
      fitNext.current = true;
      restore.current = null;
      setHistory([]);
    }
    setBusy(true);
    setError("");
    worker.current?.postMessage({ request: ++request.current, archive, ids });
  }, [archive, ids]);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (!width || !height) return;
      const old = size.current;
      size.current = { width, height };
      setView((view) => ({ ...view, x: view.x + (width - old.width) / 2, y: view.y + (height - old.height) / 2 }));
    });
    if (host.current) observer.observe(host.current);
    return () => observer.disconnect();
  }, []);
  const zoom = useCallback((factor: number, x = size.current.width / 2, y = size.current.height / 2) => setView((old) => {
    const scale = Math.min(4, Math.max(0.05, old.scale * factor));
    return { scale, x: x - (x - old.x) * scale / old.scale, y: y - (y - old.y) * scale / old.scale };
  }), []);
  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      event.preventDefault();
      event.stopPropagation();
      const rect = element.getBoundingClientRect();
      zoom(Math.exp(-Math.max(-100, Math.min(100, event.deltaY)) * 0.005), event.clientX - rect.left, event.clientY - rect.top);
    };
    element.addEventListener("wheel", wheel, { passive: false });
    return () => element.removeEventListener("wheel", wheel);
  }, [zoom]);

  const visible = useMemo(() => new Set(graph.nodes.map((node) => node.id)), [graph]);
  const remaining = neighbors(archive, selected, classes).filter((id) => !ids.includes(id)).length;
  const hidden = useMemo(() => new Map(graph.nodes.map((node) => [node.id, neighbors(archive, node.id, classes).filter((id) => !visible.has(id)).length])), [archive, graph, classes, visible]);
  const grow = (id: number) => setState({ archive, ids: expand(archive, state.ids, id, classes) });
  const focus = () => {
    setHistory((old) => [...old, { ids: state.ids, classes, view, selected, size: { ...size.current } }].slice(-16));
    fitNext.current = true;
    setState({ archive, ids: expand(archive, [selected], selected, classes) });
  };
  const undo = () => {
    const saved = history.at(-1);
    if (!saved) return;
    restore.current = saved;
    select(saved.selected);
    setClasses(saved.classes);
    setState({ archive, ids: saved.ids });
    setHistory((old) => old.slice(0, -1));
  };

  return <div className="flex h-full min-h-0 flex-col" aria-label="Archive reference graph">
    <div ref={host} className="relative min-h-0 flex-1 overflow-hidden bg-muted/10 touch-none"
      onPointerDown={(event) => {
        if (event.button !== 0 || (event.target as Element).closest('[role="toolbar"], [data-graph-controls]')) return;
        moved.current = false;
        drag.current = { x: event.clientX, y: event.clientY, moved: false };
      }}
      onPointerMove={(event) => {
        if (!drag.current) return;
        const dx = event.clientX - drag.current.x, dy = event.clientY - drag.current.y;
        if (!drag.current.moved && Math.abs(dx) + Math.abs(dy) < 4) return;
        event.currentTarget.setPointerCapture(event.pointerId);
        moved.current = true;
        setView((old) => ({ ...old, x: old.x + dx, y: old.y + dy }));
        drag.current = { x: event.clientX, y: event.clientY, moved: true };
      }}
      onPointerUp={(event) => { drag.current = null; if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId); }}
      onPointerCancel={() => { drag.current = null; }} onLostPointerCapture={() => { drag.current = null; }}>
      <svg className="h-full w-full outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring" aria-label="Object references" role="group" tabIndex={0}
        onKeyDown={(event) => {
          if (event.ctrlKey || event.metaKey || event.altKey) return;
          const pan: Record<string, [number, number]> = { ArrowLeft: [40, 0], ArrowRight: [-40, 0], ArrowUp: [0, 40], ArrowDown: [0, -40] };
          if (pan[event.key]) {
            event.preventDefault();
            const [x, y] = pan[event.key];
            setView((old) => ({ ...old, x: old.x + x, y: old.y + y }));
          } else if (["+", "=", "-", "0"].includes(event.key)) {
            event.preventDefault();
            if (event.key === "0") setView(fitted(graph));
            else zoom(event.key === "-" ? 0.8 : 1.25);
          }
        }}>
        <defs><marker id={marker} markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M 0 0 L 8 4 L 0 8 z" fill="context-stroke" /></marker></defs>
        <g data-graph-viewport transform={`translate(${view.x} ${view.y}) scale(${view.scale})`}>
          {graph.edges.map((edge) => {
            const active = edge.from === selected || edge.to === selected;
            return <g key={`${edge.from}:${edge.to}`} opacity={active ? 1 : 0.45}>
              <title>{edge.labels.join(", ")}{edge.cycle ? " (cycle)" : ""}</title>
              <path d={edge.points.map((point, index) => `${index ? "L" : "M"} ${point.x} ${point.y}`).join(" ")} fill="none" stroke={edge.cycle ? "#f59e0b" : "#71717a"} strokeWidth={active ? 1.8 : 1} strokeDasharray={edge.cycle ? "5 3" : undefined} markerEnd={`url(#${marker})`} />
              {active && <text x={edge.x} y={edge.y} textAnchor="middle" className="fill-muted-foreground text-[10px]">{caption(edge.labels.join(", "), 20)}</text>}
            </g>;
          })}
          {graph.nodes.map((node) => {
            const item = archive.nodes[node.id];
            if (!item) return null;
            const count = hidden.get(node.id) ?? 0;
            return <g key={node.id} transform={`translate(${node.x - 95} ${node.y - 31})`}>
              <g data-archive-node={node.id} role="button" tabIndex={0} aria-label={`Graph object #${node.id} ${item.type}`} aria-pressed={selected === node.id}
                className="cursor-pointer outline-none focus-visible:[&>rect]:stroke-primary"
                onClick={() => { if (!moved.current) select(node.id); }}
                onDoubleClick={() => { if (!moved.current && state.ids.length < limit) grow(node.id); }}
                onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(node.id); } }}>
                <title>{`#${node.id} ${item.type}\n${item.summary}`}</title>
                <rect width={190} height={62} rx={5} className="fill-background" stroke={selected === node.id ? "#f59e0b" : "#71717a"} strokeWidth={selected === node.id ? 2.5 : 1} />
                <text x={10} y={24} className="fill-foreground font-mono text-xs">{caption(`#${node.id} ${item.type}`)}</text>
                <text x={10} y={45} className="fill-muted-foreground text-[11px]">{caption(item.summary, count ? 20 : 27)}</text>
              </g>
              {count > 0 && <g role="button" tabIndex={0} aria-label={`Expand object #${node.id}: ${count} hidden neighbors`} aria-disabled={state.ids.length >= limit || busy}
                className="cursor-pointer outline-none focus-visible:[&>rect]:stroke-primary"
                onClick={() => { if (!moved.current && !busy && state.ids.length < limit) { select(node.id); grow(node.id); } }}
                onKeyDown={(event) => { if ((event.key === "Enter" || event.key === " ") && !busy && state.ids.length < limit) { event.preventDefault(); select(node.id); grow(node.id); } }}>
                <title>{`${count} connected objects not on canvas`}</title>
                <rect x={144} y={33} width={38} height={21} rx={4} className="fill-muted stroke-border" />
                <text x={163} y={47} textAnchor="middle" className="fill-muted-foreground text-[10px]">+{count}</text>
              </g>}
            </g>;
          })}
        </g>
      </svg>
      <div className="pointer-events-none absolute left-3 top-3 flex items-center gap-3 rounded-md border bg-background/90 px-2 py-1 text-[11px] text-muted-foreground shadow-sm backdrop-blur">
        <span>{archive.nodes.length} objects / {archive.edges} references / {archive.cycles} cycles</span>
        {archive.roots.slice(0, 3).map((root, index) => root.target !== undefined ? <button type="button" key={index} className="pointer-events-auto hover:text-foreground hover:underline" onClick={() => select(root.target!)}>{root.name} #{root.target}</button> : <span key={index} className={root.invalid ? "text-destructive" : ""}>{root.name}: {root.value}</span>)}
      </div>
      <div className="pointer-events-none absolute right-3 top-3 flex items-center gap-2 text-[11px] text-muted-foreground">
        {busy && <span role="status" className="flex items-center gap-1"><Loader2 className="size-3 animate-spin" />Laying out</span>}
        <span>{graph.nodes.length} / {archive.nodes.length} objects</span>
      </div>
      <div role="toolbar" aria-label="Archive graph controls" className="pointer-events-none absolute inset-x-2 bottom-2 flex items-end justify-between gap-2 text-[11px]">
        <div className="pointer-events-auto flex items-center gap-1 rounded-md border bg-background/95 p-1 shadow-sm">
          <Button variant="ghost" size="xs" aria-label="Expand selected object references" title={`Add up to 20 connected objects (${remaining} hidden)`} disabled={!remaining || state.ids.length >= limit || busy} onClick={() => grow(selected)}><Expand />Expand{remaining > 0 && <span className="text-muted-foreground">{remaining}</span>}</Button>
          <Button variant="ghost" size="xs" aria-label="Focus graph on selected object" title="View this neighborhood; return with Undo focus" disabled={busy} onClick={focus}><Focus />Focus</Button>
          {history.length > 0 && <Button variant="ghost" size="icon-xs" aria-label="Undo graph focus" title="Undo focus" disabled={busy} onClick={undo}><Undo2 /></Button>}
          {!semantic && hasMetadata && <label className="ml-1 flex items-center gap-1 text-muted-foreground"><input type="checkbox" checked={classes} onChange={(event) => { setClasses(event.target.checked); if (event.target.checked) setState({ archive, ids: expand(archive, state.ids, selected, true) }); }} />Class metadata</label>}
        </div>
        <div className="pointer-events-auto flex items-center rounded-md border bg-background/95 p-1 shadow-sm">
          <Button variant="ghost" size="icon-xs" aria-label="Zoom out archive graph" title="Zoom out" onClick={() => zoom(0.8)}><Minus /></Button>
          <Button variant="ghost" size="xs" aria-label="Archive graph actual size" title="100%, center selected object" onClick={() => { const node = graph.nodes.find((node) => node.id === selected); setView({ scale: 1, x: size.current.width / 2 - (node?.x ?? graph.width / 2), y: size.current.height / 2 - (node?.y ?? graph.height / 2) }); }}>{Math.round(view.scale * 100)}%</Button>
          <Button variant="ghost" size="icon-xs" aria-label="Zoom in archive graph" title="Zoom in" onClick={() => zoom(1.25)}><Plus /></Button>
          <Button variant="ghost" size="icon-xs" aria-label="Fit archive graph" title="Fit graph" onClick={() => setView(fitted(graph))}><Scan /></Button>
        </div>
      </div>
    </div>
    {(error || state.ids.length >= limit || graph.omitted > 0) && <div role="status" className="shrink-0 border-t px-3 py-2 text-xs text-muted-foreground">
      {error || (state.ids.length >= limit ? `${limit} objects on canvas. Focus a neighborhood to explore further; Undo focus restores this view.` : "")}
      {graph.omitted > 0 && <span> {graph.omitted} connections not drawn. All references remain in Properties.</span>}
      {!visible.has(selected) && <span> Selected object #{selected} is outside this canvas.</span>}
    </div>}
  </div>;
}
