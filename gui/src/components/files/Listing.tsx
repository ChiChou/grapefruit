import HexView from "@/components/shared/HexView";
import { useList } from "@/lib/use-list";
import { useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { Patch } from "@/lib/hex-edit";
import type { File, Item } from "@/lib/analysis/types";
import { address } from "@/lib/analysis/model";

export function Listing({ items, selected, onSelect, canSelect, details = false }: { details?: boolean; items: Item[]; selected?: string; onSelect(item: Item): void; canSelect?(item: Item): boolean }) {
  const { t } = useTranslation();
  const root = useRef<HTMLDivElement>(null);
  const width = useMemo(() => items.reduce((size, item) => Math.max(size, item.address === undefined ? 0 : address(item.address).length), 0), [items]);
  const rows = useVirtualizer({ count: items.length, getScrollElement: () => root.current, estimateSize: () => details ? 44 : 30, overscan: 12 });
  const keys = useList(root, { count: items.length, scroll: (index) => rows.scrollToIndex(index) });
  return <div ref={root} {...keys} className="min-h-0 flex-1 overflow-auto">
    {!items.length && <p role="status" className="p-3 text-xs text-muted-foreground">{t("no_results")}</p>}
    <div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => {
      const item = items[row.index];
      const actionable = !canSelect || canSelect(item);
      const Row = actionable ? "button" : "div";
      return <Row data-nav-index={actionable ? row.index : undefined} key={row.key} type="button" aria-pressed={actionable ? selected === item.id : undefined} title={item.name} onClick={actionable ? () => onSelect(item) : undefined} style={{ position: "absolute", top: row.start, height: row.size }} className={`flex w-full items-center gap-3 px-3 text-left text-xs outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring ${selected === item.id ? "bg-accent text-accent-foreground" : "hover:bg-accent/50"}`}>
        {item.address !== undefined && <span style={{ width: `${width}ch` }} className="shrink-0 font-mono text-[11px] text-muted-foreground">{address(item.address)}</span>}
        <span className="min-w-0 flex-1"><span className="block truncate">{item.name || '""'}</span>{details && <span className="block truncate text-[10px] text-muted-foreground">{item.detail}</span>}</span>
      </Row>;
    })}</div>
  </div>;
}

export function Bytes({ file, offset, onCommit, onOffset }: { onOffset?(offset: number): void; file: File; offset?: number; onCommit?: (patches: Patch[]) => Promise<void> }) {
  return <HexView data={new Uint8Array(file.data)} initialOffset={offset} onCommit={onCommit} onOffset={onOffset} />;
}
