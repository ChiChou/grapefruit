import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";

export function AnalysisLoading({ label, detail, compact = false }: { label: string; detail?: string; compact?: boolean }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = Date.now();
    const timer = setInterval(() => setSeconds(Math.floor((Date.now() - start) / 1000)), 1000);
    return () => clearInterval(timer);
  }, []);
  return <div role="status" className={compact ? "flex items-center gap-2 rounded border bg-background/95 px-3 py-2 text-xs shadow-sm" : "flex h-full min-h-32 flex-col items-center justify-center gap-3 p-6 text-sm"}>
    <Loader2 aria-hidden className={compact ? "size-3.5 animate-spin text-primary" : "size-5 animate-spin text-primary"} />
    <span>{label}</span>
    {detail && <span className="font-mono text-xs text-muted-foreground">{detail}</span>}
    {seconds >= 3 && <span aria-hidden className="text-xs tabular-nums text-muted-foreground">{seconds}s</span>}
  </div>;
}
