import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Package } from "lucide-react";
import { useFruityQuery } from "@/lib/queries";
import { useSession } from "@/context/SessionContext";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";

export function useRuntimeModules(scope?: string, request?: string) {
  const { mode } = useSession();
  const query = useFruityQuery(["modules"], (api) => api.symbol.modules());
  const [selected, setSelected] = useState<string[]>();
  useEffect(() => { setSelected(undefined); }, [scope, request]);
  const options = query.data ?? [];
  const presets = useMemo(() => {
    const main = (query.data ?? []).find((item) => item.main);
    const marker = main?.path.indexOf(".app/") ?? -1;
    const root = main && marker >= 0 ? main.path.slice(0, marker + 5) : undefined;
    return {
      Main: main ? [main.path] : [],
      App: root ? (query.data ?? []).filter((item) => item.path.startsWith(root)).map((item) => item.path) : main ? [main.path] : [],
      All: (query.data ?? []).map((item) => item.path),
    };
  }, [query.data]);
  const preset = scope === "__global__" ? presets.All : scope === "__main__" ? presets.Main : scope === "__app__" ? presets.App : mode === "daemon" ? presets.Main : presets.App;
  const paths = (selected ?? preset).filter((path) => options.some((item) => item.path === path));
  return { paths, setPaths: (paths: string[]) => setSelected([...new Set(paths)].sort()), options, presets, pending: query.isPending, error: query.error };
}

export function RuntimeModules({ selection }: { selection: ReturnType<typeof useRuntimeModules> }) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const scroll = useRef<HTMLDivElement>(null);
  const selected = new Set(selection.paths);
  const rows = selection.options.filter((item) => `${item.name} ${item.path}`.toLowerCase().includes(search.toLowerCase())).sort((a, b) => Number(!!b.main) - Number(!!a.main) || a.name.localeCompare(b.name));
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroll.current, estimateSize: () => 32, overscan: 8 });
  const toggle = (paths: string[], checked: boolean) => selection.setPaths(checked ? [...selection.paths, ...paths] : selection.paths.filter((path) => !paths.includes(path)));
  return <Popover open={open} onOpenChange={setOpen}><PopoverTrigger render={<Button variant="outline" size="sm" className="h-7 shrink-0 text-xs" />}><Package className="size-3.5" />Modules</PopoverTrigger>
    <PopoverContent align="start" className="w-96 max-w-[90vw] gap-2 p-2">
      <div role="group" aria-label="Module presets" className="flex items-center gap-4 border-b px-1 pb-2">
        {Object.entries(selection.presets).map(([name, paths]) => {
          const count = paths.filter((path) => selected.has(path)).length;
          return <label key={name} className="flex items-center gap-1.5 text-xs"><Checkbox disabled={!paths.length} checked={paths.length > 0 && count === paths.length} indeterminate={count > 0 && count < paths.length} onCheckedChange={(checked) => toggle(paths, checked)} />{name}</label>;
        })}
        <button type="button" className="ml-auto text-xs text-muted-foreground hover:text-foreground" onClick={() => selection.setPaths([])}>Clear</button>
      </div>
      <Input aria-label="Search modules" placeholder="Search modules" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 text-xs" />
      <div ref={scroll} className="h-72 overflow-auto">
        {selection.pending ? <p className="p-2 text-xs text-muted-foreground">Loading modules…</p> : selection.error ? <p role="alert" className="p-2 text-xs text-destructive">{selection.error.message}</p> : !rows.length ? <p className="p-2 text-xs text-muted-foreground">No modules found</p> : <div className="relative" style={{ height: virtual.getTotalSize() }}>{virtual.getVirtualItems().map((row) => {
          const item = rows[row.index];
          return <label key={item.path} title={item.path} className="absolute left-0 right-0 flex items-center gap-2 px-1 text-xs hover:bg-muted/50" style={{ height: row.size, transform: `translateY(${row.start}px)` }}><Checkbox checked={selected.has(item.path)} onCheckedChange={(checked) => toggle([item.path], checked)} /><span className="min-w-0 flex-1 truncate">{item.name}</span>{item.main && <span className="text-[10px] text-muted-foreground">Main</span>}</label>;
        })}</div>}
      </div>
    </PopoverContent>
  </Popover>;
}
