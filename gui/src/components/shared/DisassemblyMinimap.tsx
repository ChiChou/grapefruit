import { useCallback, useEffect, useMemo, useRef } from "react";

interface MinimapSection {
  name: string;
  vaddr: number;
  size: number;
  perm: string;
}

interface MinimapFunction {
  addr: number;
  size: number;
  name: string;
}

interface Props {
  sections: MinimapSection[];
  functions: MinimapFunction[];
  orientation?: "horizontal" | "vertical";
  currentAddr?: string;
  viewport?: { start: number; end: number };
  onSeek?: (addr: string, fnName?: string) => void;
}

function readCssVar(name: string, fallback: string): string {
  if (typeof getComputedStyle === "undefined") return fallback;
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
}

export function DisassemblyMinimap({ sections, functions: fns, orientation = "vertical", currentAddr, viewport, onSeek }: Props) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const range = useMemo(() => {
    if (sections.length === 0) return null;
    let lo = Infinity;
    let hi = 0;
    for (const s of sections) {
      if (s.vaddr < lo) lo = s.vaddr;
      if (s.vaddr + s.size > hi) hi = s.vaddr + s.size;
    }
    return { lo, hi, span: hi - lo || 1 };
  }, [sections]);

  const currentOffset = useMemo(() => {
    if (!currentAddr) return null;
    const n = Number(currentAddr);
    return Number.isFinite(n) ? n : null;
  }, [currentAddr]);

  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container || !range) return;

    const rect = container.getBoundingClientRect();
    const w = Math.round(rect.width);
    const h = Math.round(rect.height);
    const dpr = window.devicePixelRatio || 1;

    canvas.width = w * dpr;
    canvas.height = h * dpr;
    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    const sectionColor = readCssVar("--r2-minimap-section", "rgba(100,160,100,0.3)");
    const fnColor = readCssVar("--r2-minimap-fn", "rgba(34,211,238,0.5)");
    const cursorColor = readCssVar("--r2-minimap-cursor", "rgba(239,68,68,0.9)");
    const viewportColor = readCssVar("--r2-minimap-viewport", "rgba(255,255,255,0.16)");
    const viewportBorder = readCssVar("--r2-minimap-viewport-border", "rgba(255,255,255,0.55)");

    const horizontal = orientation === "horizontal";
    const position = (addr: number) => ((addr - range.lo) / range.span) * (horizontal ? w : h);

    for (const s of sections) {
      const start = position(s.vaddr);
      const length = Math.max((s.size / range.span) * (horizontal ? w : h), 1);
      ctx.fillStyle = sectionColor;
      if (horizontal) ctx.fillRect(start, 0, length, h);
      else ctx.fillRect(0, start, w, length);
    }

    for (const f of fns) {
      const start = position(f.addr);
      const length = Math.max((f.size / range.span) * (horizontal ? w : h), 0.5);
      ctx.fillStyle = fnColor;
      if (horizontal) ctx.fillRect(start, 0, length, h * 0.6);
      else ctx.fillRect(0, start, w * 0.6, length);
    }

    if (viewport && viewport.end >= range.lo && viewport.start <= range.hi) {
      const start = position(Math.max(range.lo, viewport.start));
      const end = position(Math.min(range.hi, viewport.end));
      ctx.fillStyle = viewportColor;
      ctx.strokeStyle = viewportBorder;
      ctx.lineWidth = 1;
      if (horizontal) {
        const width = Math.max(6, end - start);
        ctx.fillRect(start, 0.5, width, Math.max(0, h - 1));
        ctx.strokeRect(start + 0.5, 0.5, Math.max(0, width - 1), Math.max(0, h - 1));
      } else {
        const height = Math.max(6, end - start);
        ctx.fillRect(0.5, start, Math.max(0, w - 1), height);
        ctx.strokeRect(0.5, start + 0.5, Math.max(0, w - 1), Math.max(0, height - 1));
      }
    }

    if (currentOffset != null && currentOffset >= range.lo && currentOffset <= range.hi) {
      const cursor = position(currentOffset);
      ctx.fillStyle = cursorColor;
      if (horizontal) ctx.fillRect(cursor - 1, 0, 3, h);
      else ctx.fillRect(0, cursor - 1, w, 3);
    }
  }, [currentOffset, fns, orientation, range, sections, viewport]);

  useEffect(() => { draw(); }, [draw]);

  useEffect(() => {
    const obs = new ResizeObserver(() => draw());
    if (containerRef.current) obs.observe(containerRef.current);
    return () => obs.disconnect();
  }, [draw]);

  const seek = useCallback(
    (clientX: number, clientY: number) => {
      if (!range || !onSeek || !containerRef.current) return;
      const rect = containerRef.current.getBoundingClientRect();
      const ratio = Math.max(0, Math.min(1, orientation === "horizontal" ? (clientX - rect.left) / rect.width : (clientY - rect.top) / rect.height));
      const clickAddr = Math.round(range.lo + ratio * range.span);
      const addr = `0x${clickAddr.toString(16)}`;
      const fn = fns.find((entry) => clickAddr >= entry.addr && clickAddr < entry.addr + Math.max(1, entry.size));
      onSeek(addr, fn?.name);
    },
    [fns, onSeek, orientation, range],
  );

  const pointerDown = useCallback((event: React.PointerEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    seek(event.clientX, event.clientY);
  }, [seek]);

  const pointerMove = useCallback((event: React.PointerEvent<HTMLDivElement>) => {
    if (!event.currentTarget.hasPointerCapture(event.pointerId)) return;
    seek(event.clientX, event.clientY);
  }, [seek]);

  if (!range) return null;

  return (
    <div
      ref={containerRef}
      className={orientation === "horizontal" ? "h-full w-full cursor-pointer overflow-hidden rounded border" : "h-full w-11 shrink-0 cursor-pointer border-l bg-muted/10"}
      role="scrollbar"
      aria-label="Binary minimap"
      aria-orientation={orientation}
      aria-valuemin={range.lo}
      aria-valuemax={range.hi}
      aria-valuenow={currentOffset ?? undefined}
      title="Click or drag to navigate"
      style={{ touchAction: "none" }}
      onPointerDown={pointerDown}
      onPointerMove={pointerMove}
    >
      <canvas ref={canvasRef} className="block" />
    </div>
  );
}
