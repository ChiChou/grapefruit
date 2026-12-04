import type { MinimapState } from "../shared/LiveMinimap";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Linear } from "../shared/LiveLinear";
import { address } from "@/lib/analysis/model";
import type { Analysis, Item, Location } from "@/lib/analysis/types";

const notes = {};

export function NativeLinear({ analysis, item, bytes, navigate, follow, onViewport, onMinimap }: {
  analysis: Analysis; item: Item; bytes: boolean;
  navigate(location: Location): void;
  follow(value: number): void;
  onMinimap(state: MinimapState): void;
  onViewport(viewport: { start: number; end: number } | undefined): void;
}) {
  const selected = address(item.address ?? Number(item.id));
  const local = useRef(selected);
  const [anchor, setAnchor] = useState(selected);
  useEffect(() => {
    if (selected !== local.current) { local.current = selected; setAnchor(selected); }
  }, [selected]);
  const viewport = useCallback((first: string, last: string) => onViewport({ start: Number(first), end: Number(last) }), [onViewport]);
  const names = useMemo(() => new Map(analysis.lists.functions?.map((fn) => [fn.address, fn.name])), [analysis.lists.functions]);
  const symbol = useCallback((value: string) => names.get(Number(value)) ?? analysis.linear?.symbol(value), [names, analysis.linear]);
  const section = analysis.image?.sections.find((s) => s.permissions.includes("x") && Number(selected) >= Number(s.address) && Number(selected) < Number(s.address) + s.file_size);
  if (!section || !analysis.linear) return <p role="alert" className="p-3 text-xs text-destructive">Address is outside an executable section</p>;
  const bounds = { start: section.address, end: address(Number(section.address) + section.file_size), name: section.name };
  return <Linear address={anchor} bounds={bounds} selected={selected} origin={BigInt(analysis.image!.info.base)} notes={notes} bytes={bytes}
    read={analysis.linear.read} decoder={analysis.linear.decode} symbol={symbol}
    onViewport={viewport} onMinimap={onMinimap} onSelect={(value) => { local.current = value; navigate({ section: "functions", item: value, mode: "disassembly" }); }}
    onFollow={(ref) => follow(Number(ref.to))}
    onFunction={(mode) => navigate({ section: "functions", item: local.current, mode: mode === "decompiler" ? "decompiled" : "graph" })}
    onView={(mode, value) => {
      if (mode === "hex") navigate({ section: "bytes", item: address(section.offset + Number(value) - Number(section.address)) });
      else if (mode === "sections") navigate({ section: "sections" });
      else follow(Number(value));
    }} />;
}
