import { useMemo, useRef } from "react";
import type { Bounds, Op } from "@/lib/disasm/types";
import { hex } from "@/lib/disasm/range";

export interface MinimapState { bounds: Bounds; ops: Op[]; top: bigint; count: number }

export function LiveMinimap({ bounds, ops, top, count, onSeek }: MinimapState & { onSeek(address: string): void }) {
  const ref = useRef<HTMLDivElement>(null);
  const start = BigInt(bounds.start), end = BigInt(bounds.end), size = end - start;
  const ratio = (value: bigint) => Number((value - start) * 100000n / size) / 1000;
  const marks = useMemo(() => {
    const bins = new Map<number, { color: string; width: number }>();
    for (const op of ops) {
      const bin = Number((BigInt(op.address) - start) * 600n / size);
      const color = op.flow.includes("Call") ? "var(--r2-c35)" : op.flow === "Return" ? "var(--r2-c31)" : op.flow === "Direct" || op.flow === "Indirect" ? "var(--r2-c32)" : "var(--muted-foreground)";
      if (!bins.has(bin) || op.flow !== "None") bins.set(bin, { color, width: Math.min(86, 20 + op.text.length) });
    }
    return [...bins].map(([y, mark]) => ({ y, ...mark }));
  }, [ops, start, size]);
  const seek = (y: number) => {
    const rect = ref.current!.getBoundingClientRect();
    const fraction = Math.max(0, Math.min(1, (y - rect.top) / rect.height));
    const index = BigInt(Math.floor(fraction * 1000000)) * (size / 4n - 1n) / 1000000n;
    onSeek(hex(start + index * 4n));
  };
  return <div ref={ref} role="slider" tabIndex={0} aria-label="Segment minimap" aria-valuemin={0} aria-valuemax={Number(size / 4n - 1n)} aria-valuenow={Number((top - start) / 4n)} aria-valuetext={hex(top)} title={bounds.name}
    className="relative w-20 shrink-0 border-l bg-muted/20 cursor-pointer touch-none outline-none focus-visible:ring-1 focus-visible:ring-primary"
    onPointerDown={(event) => { event.currentTarget.focus(); event.currentTarget.setPointerCapture(event.pointerId); seek(event.clientY); }}
    onPointerMove={(event) => { if (event.currentTarget.hasPointerCapture(event.pointerId)) seek(event.clientY); }}
    onKeyDown={(event) => {
      const steps: Record<string, bigint> = { ArrowDown: 4n, ArrowUp: -4n, PageDown: BigInt(count * 4), PageUp: -BigInt(count * 4) };
      let value = event.key === "Home" ? start : event.key === "End" ? end - 4n : steps[event.key] !== undefined ? top + steps[event.key] : undefined;
      if (value === undefined) return;
      event.preventDefault(); value = value < start ? start : value >= end ? end - 4n : value; onSeek(hex(value));
    }}>
    <svg aria-hidden="true" viewBox="0 0 100 600" preserveAspectRatio="none" className="absolute inset-0 size-full"><rect x="5" y="0" width="2" height="600" fill="var(--border)" />{marks.map((mark) => <rect key={mark.y} x="10" y={mark.y} width={mark.width} height="1" fill={mark.color} opacity="0.7" />)}</svg>
    <div data-testid="minimap-viewport" className="pointer-events-none absolute inset-x-0 border-y border-primary/70 bg-primary/15" style={{ top: `${Math.min(99, Math.max(0, ratio(top)))}%`, height: `${Math.min(100, Math.max(1, Number(BigInt(count * 4) * 100000n / size) / 1000))}%` }} />
  </div>;
}
