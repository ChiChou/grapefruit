import { useEffect, useRef, useState } from "react";
import { extent, type Event } from "@/lib/timeline";

export function TimelineChart({ items, range, onRange, select }: { items: Event[]; range?: [number, number]; onRange: (range: [number, number]) => void; select: (id: string) => void }) {
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [width, setWidth] = useState(800);
  const [start, end] = extent(items);
  const [draft, setDraft] = useState<[number, number]>();
  const drag = useRef<number | null>(null);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(1, entry.contentRect.width)));
    if (host.current) observer.observe(host.current);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const ratio = window.devicePixelRatio || 1;
    element.width = width * ratio; element.height = 96 * ratio;
    const ctx = element.getContext("2d");
    if (!ctx) return;
    ctx.scale(ratio, ratio); ctx.clearRect(0, 0, width, 96);
    const x = (time: number) => (time - start) / (end - start) * width;
    ctx.globalAlpha = 0.6;
    for (const item of items) {
      ctx.fillStyle = item.kind === "hook" ? "#c084fc" : item.failed ? "#f87171" : "#60a5fa";
      ctx.fillRect(x(item.start), item.kind === "hook" ? 56 : 12, Math.max(2, x(item.end) - x(item.start)), 28);
    }
    const selection = draft ?? range;
    if (selection) {
      const left = Math.min(...selection), right = Math.max(...selection);
      ctx.fillStyle = "#f59e0b"; ctx.globalAlpha = 0.2; ctx.fillRect(x(left), 0, x(right) - x(left), 96);
      ctx.globalAlpha = 1; ctx.strokeStyle = "#f59e0b"; ctx.strokeRect(x(left), 1, Math.max(1, x(right) - x(left)), 94);
    }
  }, [items, width, start, end, range, draft]);
  const time = (x: number, element: HTMLElement) => start + Math.max(0, Math.min(1, (x - element.getBoundingClientRect().left) / width)) * (end - start);
  return <div className="shrink-0 border-b px-3 py-2">
    <div className="flex gap-3">
      <div className="flex w-16 shrink-0 flex-col justify-around text-[11px] text-muted-foreground"><span>Requests</span><span>Hooks</span></div>
      <div ref={host} className="min-w-0 flex-1">
        <canvas ref={canvas} role="img" aria-label="Recorded requests and hooks timeline; drag to select a time interval" className="block h-24 w-full touch-none cursor-crosshair"
          onPointerDown={(event) => { if (event.button !== 0) return; drag.current = time(event.clientX, event.currentTarget); setDraft([drag.current, drag.current]); event.currentTarget.setPointerCapture(event.pointerId); }}
          onPointerMove={(event) => { if (drag.current !== null) setDraft([drag.current, time(event.clientX, event.currentTarget)]); }}
          onPointerUp={(event) => {
            if (drag.current !== null) {
              const finish = time(event.clientX, event.currentTarget);
              if (Math.abs(finish - drag.current) / (end - start) * width > 4) onRange([Math.min(finish, drag.current), Math.max(finish, drag.current)]);
              else {
                const kind = event.clientY - event.currentTarget.getBoundingClientRect().top >= 48 ? "hook" : "request";
                const nearest = items.filter((item) => item.kind === kind).reduce<Event | undefined>((best, item) => !best || Math.abs(item.start - finish) < Math.abs(best.start - finish) ? item : best, undefined);
                if (nearest) select(nearest.id);
              }
            }
            drag.current = null; setDraft(undefined);
            if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
          }} onPointerCancel={() => { drag.current = null; setDraft(undefined); }} onLostPointerCapture={() => { drag.current = null; setDraft(undefined); }} />
        <div className="flex justify-between text-[10px] text-muted-foreground"><time title={new Date(start).toISOString()}>{new Date(start).toLocaleString()}</time><span>{((end - start) / 1000).toLocaleString(undefined, { maximumFractionDigits: 3 })} s</span><time title={new Date(end).toISOString()}>{new Date(end).toLocaleTimeString()}</time></div>
      </div>
    </div>
  </div>;
}
