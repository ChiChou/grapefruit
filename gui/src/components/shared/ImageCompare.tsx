import { useEffect, useRef, useState } from "react";

export function ImageCompare({ before, after, width, height }: { before: string; after: string; width: number; height: number }) {
  const [position, setPosition] = useState(50);
  const host = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 1, height: 1 });
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setSize({ width: entry.contentRect.width, height: entry.contentRect.height }));
    if (host.current) observer.observe(host.current);
    return () => observer.disconnect();
  }, []);
  const scale = Math.max(0, Math.min(size.width / width, size.height / height));
  return <div className="flex h-full min-h-0 flex-col p-3" aria-label="Screenshot comparison">
    <div ref={host} className="relative min-h-0 flex-1 overflow-hidden">
      <div className="absolute inset-0 flex items-center justify-center">
        <div className="relative max-h-full max-w-full" style={{ width: width * scale, height: height * scale }}>
          <img alt="Current UI capture" src={`data:image/png;base64,${after}`} className="block h-full w-full object-contain" draggable={false} />
          <img alt="Baseline UI capture" src={`data:image/png;base64,${before}`} className="absolute inset-0 h-full w-full object-contain" style={{ clipPath: `inset(0 ${100 - position}% 0 0)` }} draggable={false} />
          <div aria-hidden="true" className="absolute inset-y-0 w-px bg-primary" style={{ left: `${position}%` }} />
        </div>
      </div>
    </div>
    <div className="mt-3 flex items-center gap-3 text-xs text-muted-foreground"><span>Baseline</span><input className="min-w-0 flex-1 accent-primary" aria-label="Comparison position" type="range" min={0} max={100} value={position} onChange={(event) => setPosition(Number(event.target.value))} /><span>Current</span></div>
  </div>;
}
