import { Button } from "@/components/ui/button";
import { Download, Minus, Plus } from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import dagre from "@dagrejs/dagre";
import { highlight, plain } from "@/lib/syntax/highlight";

export interface CFGNode {
  id: string;
  label: string;
  lines: string[];
  observed?: boolean;
  links?: (string | undefined)[];
  addresses?: (string | undefined)[];
}

export interface CFGEdge {
  from: string;
  to: string;
  type: "true" | "false" | "unconditional";
}

interface CFGViewProps {
  nodes: CFGNode[];
  edges: CFGEdge[];
  fnName?: string;
  onAddress?: (address: string) => void;
  selected?: string;
  onSelect?: (address: string) => void;
}

const CHAR_W = 7.2;
const LINE_H = 16;
const PAD_X = 12;
const PAD_Y = 8;
const LABEL_H = 20;

function measureNode(node: CFGNode) {
  const maxLen = Math.max(
    node.label.length,
    ...node.lines.map((l) => plain(l).length),
  );
  const w = Math.max(maxLen * CHAR_W + PAD_X * 2, 80);
  const h = LABEL_H + node.lines.length * LINE_H + PAD_Y * 2;
  return { w, h };
}

const EDGE_COLORS: Record<CFGEdge["type"], string> = {
  true: "var(--r2-c32)",
  false: "var(--r2-c31)",
  unconditional: "var(--r2-c90)",
};

function edgePath(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return "";
  const [first, ...rest] = points;
  let d = `M ${first.x} ${first.y}`;
  for (const p of rest) d += ` L ${p.x} ${p.y}`;
  return d;
}

function arrowHead(
  points: Array<{ x: number; y: number }>,
  color: string,
): React.JSX.Element | null {
  if (points.length < 2) return null;
  const to = points[points.length - 1];
  const from = points[points.length - 2];
  const angle = Math.atan2(to.y - from.y, to.x - from.x);
  const size = 6;
  const x1 = to.x - size * Math.cos(angle - Math.PI / 6);
  const y1 = to.y - size * Math.sin(angle - Math.PI / 6);
  const x2 = to.x - size * Math.cos(angle + Math.PI / 6);
  const y2 = to.y - size * Math.sin(angle + Math.PI / 6);
  return (
    <polygon points={`${to.x},${to.y} ${x1},${y1} ${x2},${y2}`} fill={color} />
  );
}

function downloadSvg(svgEl: SVGSVGElement, name: string) {
  const clone = svgEl.cloneNode(true) as SVGSVGElement;
  clone.removeAttribute("style");
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");

  // Inline computed styles for portability
  const style = getComputedStyle(document.documentElement);
  const vars = [
    "--r2-cfg-canvas", "--r2-cfg-node", "--r2-cfg-border",
    "--r2-cfg-label", "--r2-cfg-text", "--r2-c31", "--r2-c32", "--r2-c90", "--r2-c33", "--r2-c35", "--r2-c36", "--r2-c94", "--syntax-comment",
  ];
  const defs = clone.querySelector("defs") ?? clone.insertBefore(document.createElementNS("http://www.w3.org/2000/svg", "defs"), clone.firstChild);
  const css = document.createElementNS("http://www.w3.org/2000/svg", "style");
  css.textContent = `:root{${vars.map((v) => `${v}:${style.getPropertyValue(v)}`).join(";")}}`;
  defs.appendChild(css);

  // Add background rect
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("width", "100%");
  bg.setAttribute("height", "100%");
  bg.setAttribute("fill", style.getPropertyValue("--r2-cfg-canvas").trim() || "#1a1a2e");
  clone.insertBefore(bg, clone.firstChild);

  const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: "image/svg+xml" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${name.replace(/[^\w.-]/g, "_")}.svg`;
  a.click();
  URL.revokeObjectURL(url);
}

export const CFGView = memo(function CFGView({ nodes, edges, fnName, onAddress, selected, onSelect }: CFGViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  useEffect(() => { if (onSelect) containerRef.current?.focus(); }, [onSelect]);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isDragging, setIsDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });

  const layout = useMemo(() => {
    const g = new dagre.graphlib.Graph();
    g.setGraph({ rankdir: "TB", nodesep: 30, ranksep: 40, marginx: 20, marginy: 20 });
    g.setDefaultEdgeLabel(() => ({}));

    for (const node of nodes) {
      const { w, h } = measureNode(node);
      g.setNode(node.id, { width: w, height: h });
    }
    for (const edge of edges) {
      g.setEdge(edge.from, edge.to, { type: edge.type });
    }

    dagre.layout(g);

    const laidOutNodes = nodes.map((node) => {
      const n = g.node(node.id);
      const { w, h } = measureNode(node);
      return { ...node, lines: node.lines.map((line) => highlight(line, "assembly").replace(/<span class="hljs-([\w-]+)">/g, (_, scope: string) => `<tspan fill="var(${({ keyword: "--r2-c35", variable: "--r2-c36", number: "--r2-c33", symbol: "--r2-c94", string: "--r2-c32", comment: "--syntax-comment" } as Record<string, string>)[scope] ?? "--r2-cfg-text"})">`).replace(/<\/span>/g, "</tspan>")), x: n.x - w / 2, y: n.y - h / 2, w, h };
    });

    const laidOutEdges = edges.map((edge) => {
      const e = g.edge(edge.from, edge.to);
      return { ...edge, points: e.points as Array<{ x: number; y: number }> };
    });

    const graphInfo = g.graph();
    const totalW = (graphInfo.width ?? 800) + 40;
    const totalH = (graphInfo.height ?? 600) + 40;

    return { nodes: laidOutNodes, edges: laidOutEdges, width: totalW, height: totalH };
  }, [nodes, edges]);

  const position = useCallback((fit = false) => {
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect?.width || !rect.height) return;
    const scale = fit ? Math.max(0.05, Math.min(1, rect.width / layout.width * 0.95, rect.height / layout.height * 0.95)) : 1;
    const entry = layout.nodes[0];
    setZoom(scale);
    setPan(fit || !entry ? {
      x: (rect.width - layout.width * scale) / 2,
      y: (rect.height - layout.height * scale) / 2,
    } : {
      x: Math.max(20, (rect.width - entry.w) / 2) - entry.x,
      y: 20 - entry.y,
    });
  }, [layout]);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    let previous: { width: number; height: number } | undefined;
    const observer = new ResizeObserver(() => {
      const width = element.clientWidth;
      const height = element.clientHeight;
      if (!width || !height) return;
      if (!previous) position();
      else if (width !== previous.width || height !== previous.height) {
        const dx = (width - previous.width) / 2;
        setPan((value) => ({ x: value.x + dx, y: value.y }));
      }
      previous = { width, height };
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [position]);

  const scale = useCallback((factor: number, anchor?: { x: number; y: number }) => {
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const point = anchor ?? { x: rect.width / 2, y: rect.height / 2 };
    const next = Math.max(0.05, Math.min(5, zoom * factor));
    setPan({ x: point.x - (point.x - pan.x) * next / zoom, y: point.y - (point.y - pan.y) * next / zoom });
    setZoom(next);
  }, [zoom, pan]);

  const handleWheel = useCallback((e: WheelEvent) => {
    e.preventDefault();
    if (e.ctrlKey || e.metaKey) {
      const rect = containerRef.current!.getBoundingClientRect();
      scale(e.deltaY > 0 ? 0.92 : 1.08, { x: e.clientX - rect.left, y: e.clientY - rect.top });
    } else {
      setPan((prev) => ({ x: prev.x - e.deltaX, y: prev.y - e.deltaY }));
    }
  }, [scale]);

  const handleMouseDown = useCallback(
    (e: React.MouseEvent) => {
      if (e.button === 0) {
        setIsDragging(true);
        setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
      }
    },
    [pan],
  );

  const handleMouseMove = useCallback(
    (e: React.MouseEvent) => {
      if (isDragging) {
        setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
      }
    },
    [isDragging, dragStart],
  );

  const handleMouseUp = useCallback(() => setIsDragging(false), []);

  useEffect(() => {
    const el = containerRef.current;
    if (el) el.addEventListener("wheel", handleWheel, { passive: false });
    window.addEventListener("mouseup", handleMouseUp);
    return () => {
      if (el) el.removeEventListener("wheel", handleWheel);
      window.removeEventListener("mouseup", handleMouseUp);
    };
  }, [handleWheel, handleMouseUp]);

  if (nodes.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        No graph data available
      </div>
    );
  }

  return (
    <div className="h-full">
      <div
        ref={containerRef}
        className="relative h-full overflow-hidden outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
        tabIndex={0}
        aria-label="Control flow graph"
        onKeyDown={(event) => {
          if (event.key === "0") { event.preventDefault(); position(); }
          else if (event.key.toLowerCase() === "f") { event.preventDefault(); position(true); }
          else if (["+", "=", "-"].includes(event.key)) { event.preventDefault(); scale(event.key === "-" ? 1 / 1.2 : 1.2); }
          else if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(event.key)) {
            event.preventDefault();
            setPan((value) => ({ x: value.x + (event.key === "ArrowLeft" ? 40 : event.key === "ArrowRight" ? -40 : 0), y: value.y + (event.key === "ArrowUp" ? 40 : event.key === "ArrowDown" ? -40 : 0) }));
          }
        }}
        style={{ cursor: isDragging ? "grabbing" : "grab", background: "var(--r2-cfg-canvas)" }}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
      >
        <div role="toolbar" aria-label="Graph controls" className="absolute bottom-3 right-3 z-10 flex items-center gap-0.5 rounded-md border bg-background/90 p-1 text-xs text-muted-foreground shadow backdrop-blur" onMouseDown={(event) => event.stopPropagation()}>
          <Button size="icon-xs" variant="ghost" aria-label="Zoom out" onClick={() => scale(1 / 1.2)}><Minus /></Button>
          <Button size="xs" variant="ghost" aria-label="Actual size (100%)" onClick={() => position()}><output className="min-w-9 text-center tabular-nums" aria-label="Graph zoom">{Math.round(zoom * 100)}%</output></Button>
          <Button size="icon-xs" variant="ghost" aria-label="Zoom in" onClick={() => scale(1.2)}><Plus /></Button>
          <Button size="xs" variant="ghost" onClick={() => position(true)}>Fit</Button>
          <Button size="icon-xs" variant="ghost" aria-label="Download SVG" title="Download SVG" onClick={() => { if (svgRef.current) downloadSvg(svgRef.current, fnName ?? "cfg"); }}><Download /></Button>
        </div>
        <svg
          ref={svgRef}
          width={layout.width}
          height={layout.height}
          style={{
            transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
            transformOrigin: "0 0",
            position: "absolute",
          }}
        >
          {layout.edges.map((edge, i) => {
            const color = EDGE_COLORS[edge.type];
            return (
              <g key={i}>
                <path
                  d={edgePath(edge.points)}
                  fill="none"
                  stroke={color}
                  strokeWidth={1.5}
                />
                {arrowHead(edge.points, color)}
              </g>
            );
          })}
          {layout.nodes.map((node) => (
            <g key={node.id} data-block={node.id} data-observed={node.observed || undefined} transform={`translate(${node.x}, ${node.y})`}>
              <rect
                width={node.w}
                height={node.h}
                rx={4}
                fill="var(--r2-cfg-node)"
                stroke={node.observed ? "var(--primary)" : "var(--r2-cfg-border)"}
                strokeWidth={node.observed ? 3 : 1}
              />
              <text
                x={PAD_X}
                y={LABEL_H - 4}
                fill="var(--r2-cfg-label)"
                fontSize={12}
                fontFamily="ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace"
                fontWeight={600}
              >
                {node.label}
              </text>
              <line x1={0} y1={LABEL_H} x2={node.w} y2={LABEL_H} stroke={node.observed ? "var(--primary)" : "var(--r2-cfg-border)"} strokeWidth={0.5} />
              {node.lines.map((line, i) => (
                <text
                  key={i}
                  data-instruction={node.addresses?.[i]}
                  fontWeight={selected === node.addresses?.[i] ? 700 : undefined}
                  role={onAddress && node.links?.[i] ? "link" : undefined}
                  tabIndex={onAddress && node.links?.[i] ? 0 : undefined}
                  className={onAddress && node.links?.[i] ? "cursor-pointer hover:underline" : undefined}
                  onMouseDown={(event) => { if (node.links?.[i] || onSelect) { event.stopPropagation(); event.preventDefault(); } }}
                  onClick={() => { const instruction = node.addresses?.[i]; if (instruction) onSelect?.(instruction); const address = node.links?.[i]; if (address) onAddress?.(address); containerRef.current?.focus(); }}
                  onKeyDown={(event) => { const address = node.links?.[i]; if (address && event.key === "Enter") onAddress?.(address); }}
                  x={PAD_X}
                  y={LABEL_H + PAD_Y + (i + 1) * LINE_H - 3}
                  fill="var(--r2-cfg-text)"
                  fontSize={11}
                  xmlSpace="preserve"
                  fontFamily="ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace"
                >
                  <tspan dangerouslySetInnerHTML={{ __html: line }} />
                </text>
              ))}
            </g>
          ))}
        </svg>
      </div>
    </div>
  );
});
