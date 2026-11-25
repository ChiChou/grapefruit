import HexView from "@/components/shared/HexView";
import { useList } from "@/lib/use-list";
import { useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useVirtualizer } from "@tanstack/react-virtual";
import * as store from "@/lib/analysis/store";
import type { File, Item } from "@/lib/analysis/types";
import { address } from "@/lib/analysis/model";

export function Listing({ items, selected, onSelect, details = false }: { details?: boolean; items: Item[]; selected?: string; onSelect(item: Item): void }) {
  const { t } = useTranslation();
  const root = useRef<HTMLDivElement>(null);
  const width = useMemo(() => items.reduce((size, item) => Math.max(size, item.address === undefined ? 0 : address(item.address).length), 0), [items]);
  const rows = useVirtualizer({ count: items.length, getScrollElement: () => root.current, estimateSize: () => details ? 44 : 30, overscan: 12 });
  const keys = useList(root, { count: items.length, scroll: (index) => rows.scrollToIndex(index) });
  return <div ref={root} {...keys} className="min-h-0 flex-1 overflow-auto">
    {!items.length && <p role="status" className="p-3 text-xs text-muted-foreground">{t("no_results")}</p>}
    <div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => {
      const item = items[row.index];
      return <button data-nav-index={row.index} key={item.id} type="button" aria-pressed={selected === item.id} title={item.name} onClick={() => onSelect(item)} style={{ position: "absolute", top: row.start, height: row.size }} className={`flex w-full items-center gap-3 px-3 text-left text-xs outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring ${selected === item.id ? "bg-accent text-accent-foreground" : "hover:bg-accent/50"}`}>
        {item.address !== undefined && <span style={{ width: `${width}ch` }} className="shrink-0 font-mono text-[11px] text-muted-foreground">{address(item.address)}</span>}
        <span className="min-w-0 flex-1"><span className="block truncate">{item.name || '""'}</span>{details && <span className="block truncate text-[10px] text-muted-foreground">{item.detail}</span>}</span>
      </button>;
    })}</div>
  </div>;
}

export function Bytes({ file }: { file: File }) {
  return <HexView data={new Uint8Array(file.data)} onCommit={(patches) => store.patch(file.id, file.data.byteLength, patches)} />;
}
