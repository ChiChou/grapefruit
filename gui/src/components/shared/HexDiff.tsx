import { useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useVirtualizer } from "@tanstack/react-virtual";
import { formatByte } from "@/lib/hex";
import type { Draft } from "@/lib/hex-edit";

export function HexDiff({ draft, base, onSelect }: { draft: Draft; base: string; onSelect(offset: number): void }) {
  const { t } = useTranslation();
  const scroll = useRef<HTMLDivElement>(null);
  const entries = useMemo(() => [...draft].sort(([a], [b]) => a - b), [draft]);
  const rows = useVirtualizer({ count: entries.length, getScrollElement: () => scroll.current, estimateSize: () => 24, overscan: 3 });
  return <div role="table" aria-label={t("hex_changes")} className="shrink-0 border-t text-xs">
    <div role="row" className="grid grid-cols-3 border-b bg-muted/30 px-3 py-1 text-[11px] text-muted-foreground">
      <span role="columnheader">{t("hex_offset")}</span><span role="columnheader">{t("hex_original")}</span><span role="columnheader">{t("hex_edited")}</span>
    </div>
    <div ref={scroll} className="overflow-auto" style={{ height: Math.min(entries.length, 5) * 24 }}>
      <div role="rowgroup" className="relative" style={{ height: rows.getTotalSize() }}>
        {rows.getVirtualItems().map((row) => {
          const [offset, change] = entries[row.index];
          const address = `0x${(BigInt(base) + BigInt(offset)).toString(16)}`;
          return <div role="row" key={offset} className="absolute inset-x-0 grid grid-cols-3 items-center px-3 font-mono" style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
            <span role="cell"><button type="button" className="hover:underline" onClick={() => onSelect(offset)}>{address}</button></span>
            <span role="cell" className="text-muted-foreground line-through">{formatByte(change.before)}</span>
            <span role="cell" className="font-semibold text-primary">{formatByte(change.after)}</span>
          </div>;
        })}
      </div>
    </div>
  </div>;
}
