import { LoadingRows } from "@/components/shared/Loading";
import { PanelActions } from "@/components/shared/PanelActions";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Search, RefreshCw, ArrowUpRight } from "lucide-react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useDock } from "@/context/DockContext";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { usePlatformQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";

export function ModulesPanel() {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState("");
  const scrollRef = useRef<HTMLDivElement>(null);
  const { data: modules = [], isLoading, isFetching, error, refetch } = usePlatformQuery(["modules"], (api) => api.symbol.modules());
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return modules.filter((mod) => mod.name.toLowerCase().includes(query) || mod.path.toLowerCase().includes(query));
  }, [modules, search]);
  const virtualizer = useVirtualizer({ count: filtered.length, getScrollElement: () => scrollRef.current, estimateSize: () => 76, overscan: 5 });
  const keys = useList(scrollRef, { count: filtered.length, scroll: (index) => virtualizer.scrollToIndex(index) });
  const select = (mod: (typeof modules)[number]) => {
    setSelected(mod.path);
    openFilePanel({ id: "module-preview", component: "moduleDetail", title: mod.name, params: { mod } });
  };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 items-center gap-2 border-b px-2 py-1.5">
      <div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label={t("modules_search")} placeholder={t("modules_search")} value={search} onChange={(e) => setSearch(e.target.value)} className="h-7 pl-7 text-xs" /></div>
      <PanelActions><Button variant="ghost" size="icon-xs" aria-label={t("reload")} title={t("reload")} data-action="refresh" disabled={isFetching} onClick={() => void refetch()}><RefreshCw className={isFetching ? "animate-spin" : ""} /></Button></PanelActions>
    </div>
    {error && <div role="alert" className="p-3 text-xs text-destructive">{error.message}</div>}
    <div ref={scrollRef} {...keys} className="min-h-0 flex-1 overflow-auto">
      {isLoading ? <LoadingRows /> : !filtered.length ? <p className="p-3 text-xs text-muted-foreground">{t("no_results")}</p> : <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
        {virtualizer.getVirtualItems().map((row) => {
          const mod = filtered[row.index];
          return <div key={row.key} className={`group absolute left-0 top-0 w-full border-b border-border/40 hover:bg-muted/40 focus-within:bg-muted/40 ${selected === mod.path ? "bg-accent/60" : ""}`} style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
            <button type="button" data-nav-index={row.index} aria-label={mod.name} title={mod.path} className="flex h-full w-full min-w-0 flex-col justify-center gap-1 px-3 pr-9 text-left outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring" aria-pressed={selected === mod.path} onFocus={() => select(mod)} onClick={() => select(mod)}>
              <span className="block w-full truncate text-[13px]">{mod.name}</span>
              <span className="block w-full truncate font-mono text-xs text-muted-foreground">{mod.base.toLowerCase()}–0x{(BigInt(mod.base) + BigInt(mod.size)).toString(16)}</span>
              <span className="block w-full truncate text-xs text-muted-foreground">{mod.path}</span>
            </button>
            <Button variant="ghost" size="icon-xs" className="absolute right-2 top-1 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" aria-label={`Open ${mod.name} in new tab`} title="Open in new tab" onClick={() => openFilePanel({ id: `module-detail:${mod.path}`, component: "moduleDetail", title: mod.name, params: { mod } })}><ArrowUpRight /></Button>
          </div>;
        })}
      </div>}
    </div>
  </div>;
}
