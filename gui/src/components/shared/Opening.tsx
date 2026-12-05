import type { ReactNode } from "react";
import { Loader2 } from "lucide-react";

export function Opening({ busy, children }: { busy: boolean; children: ReactNode }) {
  return <div className="relative h-full min-h-0" aria-busy={busy}>
    <div inert={busy} className="h-full min-h-0">{children}</div>
    {busy && <div role="status" className="absolute inset-0 z-30 flex items-center justify-center bg-background/70"><div className="flex items-center gap-3 rounded-md border bg-popover px-5 py-4 text-sm shadow-lg"><Loader2 className="size-4 animate-spin" />Opening file…</div></div>}
  </div>;
}
