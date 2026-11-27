import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronLeft, ChevronRight, Minus, Plus, Scan, Focus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { bytes, color, fraction, hit, windowAt, type Segment, type Window } from "@/lib/regions";

export function RegionMap({ items, total, selected, select, points = [] }: { items: Segment[]; total: bigint; selected?: string; select: (base: string) => void; points?: string[] }) {
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [width, setWidth] = useState(800);
  const [view, setView] = useState<Window>({ start: 0n, end: total });
  const [source, setSource] = useState(items);
  if (source !== items) { setSource(items); setView({ start: 0n, end: total }); }
  const span = view.end - view.start;
  const [hover, setHover] = useState<Segment>();
  const markers = useMemo(() => points.slice(0, 2000).flatMap((value) => {
    const address = BigInt(value), item = items.find((entry) => { const base = BigInt(entry.region.base); return address >= base && address < base + BigInt(entry.region.size); });
    return item ? [item.start + address - BigInt(item.region.base)] : [];
  }), [items, points]);
  const drag = useRef<{ x: number; view: Window; moved: boolean } | null>(null);
  const live = useRef({ view, total, width });
  live.current = { view, total, width };
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(1, entry.contentRect.width)));
    if (host.current) observer.observe(host.current);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const scale = window.devicePixelRatio || 1;
    element.width = Math.round(width * scale); element.height = 72 * scale;
    const ctx = element.getContext("2d");
    if (!ctx) return;
    ctx.scale(scale, scale);
    ctx.clearRect(0, 0, width, 72);
    for (const item of items) {
      if (item.end <= view.start || item.start >= view.end) continue;
      const x = Math.max(0, fraction(item.start - view.start, span) * width);
      const end = Math.min(width, fraction(item.end - view.start, span) * width);
      ctx.fillStyle = color(item.region.protection);
      ctx.globalAlpha = selected && selected !== item.region.base ? 0.5 : 0.85;
      ctx.fillRect(x, 12, Math.max(1, end - x), 48);
    }
    const active = items.find((item) => item.region.base === selected);
    if (active && active.end > view.start && active.start < view.end) {
      const x = Math.max(0, fraction(active.start - view.start, span) * width);
      const end = Math.min(width, fraction(active.end - view.start, span) * width);
      ctx.globalAlpha = 1; ctx.strokeStyle = "#f59e0b"; ctx.lineWidth = 2;
      ctx.strokeRect(x + 1, 8, Math.max(2, end - x - 2), 56);
    }
    ctx.globalAlpha = 1; ctx.fillStyle = "#f43f5e";
    for (const marker of markers) if (marker >= view.start && marker < view.end) ctx.fillRect(fraction(marker - view.start, span) * width, 5, 1, 62);
  }, [items, width, view, span, selected, markers]);
  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const current = live.current, span = current.view.end - current.view.start;
      const rect = element.getBoundingClientRect();
      const x = Math.max(0, Math.min(rect.width, event.clientX - rect.left));
      const point = BigInt(Math.round(x / Math.max(1, rect.width) * 1_000_000));
      const delta = event.deltaY * (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? rect.width : 1);
      const scale = BigInt(Math.round(Math.max(0.2, Math.min(5, Math.exp(delta * 0.01))) * 1_000_000));
      const size = span * scale / 1_000_000n;
      const anchor = current.view.start + span * point / 1_000_000n;
      setView(windowAt(anchor - size * point / 1_000_000n, size, current.total));
    };
    element.addEventListener("wheel", wheel, { passive: false });
    return () => element.removeEventListener("wheel", wheel);
  }, []);
  const zoom = (factor: bigint) => {
    const size = factor > 0n ? span / factor : span * -factor;
    setView(windowAt(view.start + (span - size) / 2n, size, total));
  };
  const pan = (direction: bigint) => setView(windowAt(view.start + direction * span / 3n, span, total));
  const active = items.find((item) => item.region.base === selected);
  return <div ref={host} className="shrink-0 border-b px-3 py-2">
    <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
      <span className="ml-auto">{bytes(span)} visible</span>
      <Button variant="ghost" size="icon-xs" aria-label="Zoom out map" disabled={span >= total} onClick={() => zoom(-2n)}><Minus /></Button>
      <Button variant="ghost" size="icon-xs" aria-label="Zoom in map" disabled={span <= 1n} onClick={() => zoom(2n)}><Plus /></Button>
      <Button variant="ghost" size="icon-xs" aria-label="Pan memory map left" disabled={view.start === 0n} onClick={() => pan(-1n)}><ChevronLeft /></Button>
      <Button variant="ghost" size="icon-xs" aria-label="Pan memory map right" disabled={view.end === total} onClick={() => pan(1n)}><ChevronRight /></Button>
      <Button variant="ghost" size="icon-xs" aria-label="Fit selected region" disabled={!active} onClick={() => active && setView(windowAt(active.start, active.end - active.start, total))}><Focus /></Button>
      <Button variant="ghost" size="icon-xs" aria-label="Fit all regions" onClick={() => setView({ start: 0n, end: total })}><Scan /></Button>
    </div>
    <canvas ref={canvas} role="img" aria-label="Memory regions by mapped size and protection; pinch to zoom, drag to pan, or select a region" className="block h-[72px] w-full touch-none cursor-grab active:cursor-grabbing"
      onPointerDown={(event) => { if (event.button !== 0) return; event.currentTarget.setPointerCapture(event.pointerId); drag.current = { x: event.clientX, view, moved: false }; }}
      onPointerMove={(event) => {
        const x = event.clientX - event.currentTarget.getBoundingClientRect().left;
        if (drag.current) {
          const dx = event.clientX - drag.current.x;
          if (Math.abs(dx) > 4) drag.current.moved = true;
          const size = drag.current.view.end - drag.current.view.start;
          setView(windowAt(drag.current.view.start - BigInt(Math.round(dx / width * 1000000)) * size / 1000000n, size, total));
        } else setHover(hit(items, view.start + BigInt(Math.floor(Math.max(0, x) / width * 1000000)) * span / 1000000n));
      }}
      onPointerUp={(event) => {
        if (drag.current && !drag.current.moved) {
          const x = event.clientX - event.currentTarget.getBoundingClientRect().left;
          const item = hit(items, view.start + BigInt(Math.floor(Math.max(0, x) / width * 1000000)) * span / 1000000n);
          if (item) select(item.region.base);
        }
        drag.current = null;
        if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
      }}
      onPointerCancel={() => { drag.current = null; }} onLostPointerCapture={() => { drag.current = null; }} onPointerLeave={() => setHover(undefined)} />
    <div className="flex min-h-5 items-center gap-3 text-[11px] text-muted-foreground">
      {hover ? <span className="truncate font-mono">{hover.region.base} / {hover.region.protection} / {bytes(hover.region.size)} / {hover.region.module ?? hover.region.file?.path ?? "Anonymous"}</span> : ["r--", "rw-", "r-x", "rwx"].map((perm) => <span key={perm} className="flex items-center gap-1"><i className="size-2 rounded-sm" style={{ background: color(perm) }} />{perm}</span>)}
    </div>
  </div>;
}
