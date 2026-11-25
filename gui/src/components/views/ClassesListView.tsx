import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Braces, FileCode, Search, RefreshCw } from "lucide-react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useDock } from "@/context/DockContext";
import { useFruityQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";

export function ClassesListView({ path }: { path: string }) {
  const { openFilePanel } = useDock();
  const { t } = useTranslation();
  const [search, setSearch] = useState("");
  const term = useDeferredValue(search.trim().toLowerCase());
  const [columns, setColumns] = useState(1);
  const ref = useRef<HTMLDivElement>(null);
  const query = useFruityQuery(["moduleClasses", path], (api) => api.classdump.classesForModule(path));
  const classes = useMemo(() => [...(query.data ?? [])].sort((a, b) => a.localeCompare(b)), [query.data]);
  const filtered = useMemo(() => classes.filter((name) => name.toLowerCase().includes(term)), [classes, term]);
  useEffect(() => {
    if (!ref.current) return;
    const observer = new ResizeObserver(([entry]) => setColumns(Math.max(1, Math.min(4, Math.floor(entry.contentRect.width / 360)))));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  const rows = useVirtualizer({ count: Math.ceil(filtered.length / columns), getScrollElement: () => ref.current, estimateSize: () => 34, overscan: 6 });
  const keys = useList(ref, { grid: true, count: filtered.length, scroll: (index) => rows.scrollToIndex(Math.floor(index / columns)) });
  useEffect(() => { ref.current?.scrollTo({ top: 0 }); }, [term]);
  const open = (className: string, dump = false) => openFilePanel({
    id: `${dump ? "classdump" : "class"}_${className}`, component: dump ? "classDump" : "classDetail",
    title: dump ? `Classdump · ${className}` : className, params: { className },
  });
  const highlight = (name: string) => {
    const index = name.toLowerCase().indexOf(term);
    if (!term || index < 0) return name;
    return <>{name.slice(0, index)}<mark className="bg-primary/15 text-foreground">{name.slice(index, index + term.length)}</mark>{name.slice(index + term.length)}</>;
  };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 shrink-0 items-center gap-3 border-b px-3 py-1.5">
      <div className="relative min-w-0 max-w-md flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label="Search module classes" placeholder="Search classes" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-7 text-xs" /></div>
      <span className="shrink-0 text-[11px] tabular-nums text-muted-foreground">{filtered.length.toLocaleString()} / {classes.length.toLocaleString()}</span>
      <Button size="icon-xs" variant="ghost" className="ml-auto" data-action="refresh" title={t("reload")} aria-label={t("reload")} disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} /></Button>
    </div>
    {query.error && <p role="alert" className="border-b px-3 py-2 text-xs text-destructive">{query.error.message}</p>}
    <div ref={ref} {...keys} aria-label="Module classes" aria-busy={query.isLoading || search.trim().toLowerCase() !== term} className="min-h-0 flex-1 overflow-auto">
      {query.isLoading ? <div className="space-y-3 p-3">{Array.from({ length: 12 }, (_, i) => <Skeleton key={i} className="h-5 max-w-sm" />)}</div> : filtered.length ? <div style={{ height: rows.getTotalSize(), position: "relative" }}>
        {rows.getVirtualItems().map((row) => <div key={row.key} className="absolute left-0 top-0 grid w-full" style={{ height: row.size, transform: `translateY(${row.start}px)`, gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}>
          {filtered.slice(row.index * columns, (row.index + 1) * columns).map((name, column) => <div key={name} className="group flex min-w-0 items-center gap-2 border-b border-r border-border/30 px-3 hover:bg-muted/50 focus-within:bg-muted/50">
            <Braces aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground" />
            <button type="button" data-nav-index={row.index * columns + column} title={name} onClick={() => open(name)} className="min-w-0 flex-1 truncate text-left font-mono text-xs">{highlight(name)}</button>
            <Button size="icon-xs" variant="ghost" className="opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" title={`Classdump · ${name}`} aria-label={`Classdump · ${name}`} onClick={() => open(name, true)}><FileCode className="size-3" /></Button>
          </div>)}
        </div>)}
      </div> : <p className="p-4 text-xs text-muted-foreground">{t("no_results")}</p>}
    </div>
  </div>;
}
