import { LoadingRows } from "@/components/shared/Loading";
import { useRef, type ReactNode } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useList } from "@/lib/use-list";

export function RuntimeList<T>({ items, row, label, loading = false }: { items: T[]; row(item: T, index: number): ReactNode; label: string; loading?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: items.length, getScrollElement: () => ref.current, estimateSize: () => 52, overscan: 6 });
  const keys = useList(ref, { count: items.length, scroll: (index) => virtual.scrollToIndex(index) });
  return <div ref={ref} {...keys} aria-label={label} className="min-h-0 flex-1 overflow-auto">
    {loading ? <LoadingRows /> : !items.length ? <p className="p-3 text-xs text-muted-foreground">No results</p> : <div style={{ height: virtual.getTotalSize(), position: "relative" }}>
      {virtual.getVirtualItems().map((item) => <div key={item.key} className="absolute left-0 top-0 flex w-full min-w-0 items-center gap-2 border-b border-border/30 px-3 hover:bg-muted/50 focus-within:bg-muted/50" style={{ height: item.size, transform: `translateY(${item.start}px)` }}>{row(items[item.index], item.index)}</div>)}
    </div>}
  </div>;
}
