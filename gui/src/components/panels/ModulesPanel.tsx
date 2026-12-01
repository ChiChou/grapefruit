import { panel as nativePanel } from "@/lib/disasm/panels";
import { LoadingRows } from "@/components/shared/Loading";
import { PanelActions } from "@/components/shared/PanelActions";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Search, RefreshCw, FileCode, ExternalLink, Download, MoreHorizontal } from "lucide-react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useFileOpen } from "../files/FileActions";
import { useDock } from "@/context/DockContext";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Platform, useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator } from "@/components/ui/dropdown-menu";
import type { ModuleInfo } from "@agent/common/symbol";

const views = [
  ["moduleGraph", "Dependencies"],
  ["binaryLayout", "Binary layout"],
  ["moduleImports", "imports"], ["moduleExported", "exports"],
  ["moduleSymbols", "symbols"], ["moduleRuntime", "Runtime types"],
] as const;

function ModuleActions({ mod }: { mod: ModuleInfo }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const { platform, device, pid, fruity, droid } = useSession();
  const { open, busy } = useFileOpen();
  const [dumping, setDumping] = useState(false);
  async function dump() {
    if (dumping) return;
    setDumping(true);
    try {
      const url = `/api/dump/${device}/${pid}?path=${encodeURIComponent(mod.path)}`;
      const response = await fetch(url, { method: "HEAD" });
      if (!response.ok) throw new Error(t("dump_decrypted_error"));
      location.assign(url);
    } catch (error) { toast.error(String(error)); }
    finally { setDumping(false); }
  }
  return <>
    <DropdownMenuGroup>
      <DropdownMenuLabel>{t("views")}</DropdownMenuLabel>
      {(["linear", "hex", "sections"] as const).map((view) => <DropdownMenuItem key={view} onClick={() => {
        const rpc = platform === Platform.Droid ? droid : fruity;
        if (view === "linear" && rpc) void rpc.symbol.sections(mod.path).then((sections) => {
          const first = sections.find((s) => s.name === "__text" || s.name === ".text");
          openFilePanel(nativePanel(mod, view, first?.addr ?? mod.base));
        }).catch((error) => toast.error(String(error)));
        else openFilePanel(nativePanel(mod, view, mod.base));
      }}>{view === "linear" ? "Linear View" : view === "hex" ? "Hex View" : "Sections"}</DropdownMenuItem>)}
      {views.filter(([view]) => platform !== Platform.Droid || view !== "moduleRuntime").map(([view, label]) => <DropdownMenuItem key={view} onClick={() => openFilePanel({ id: `${view}:${mod.path}`, component: view, title: `${mod.name}: ${t(label)}`, params: { path: mod.path } })}>{t(label)}</DropdownMenuItem>)}
    </DropdownMenuGroup>
    <DropdownMenuSeparator />
    <DropdownMenuGroup>
      <DropdownMenuLabel>{t("file")}</DropdownMenuLabel>
      <DropdownMenuItem disabled={busy} onClick={() => void open(mod.name, { path: mod.path })}><FileCode />{t("file_open_analysis")}</DropdownMenuItem>
      <DropdownMenuItem disabled={busy} onClick={() => void open(mod.name, { path: mod.path }, true)}><ExternalLink />{t("file_new_window")}</DropdownMenuItem>
      {platform !== Platform.Droid && <DropdownMenuItem disabled={dumping} onClick={() => void dump()}><Download />{t("dump_decrypted")}</DropdownMenuItem>}
    </DropdownMenuGroup>
  </>;

}

function ModuleRange({ mod }: { mod: ModuleInfo }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const range = `${mod.base.toLowerCase()}–0x${(BigInt(mod.base) + BigInt(mod.size)).toString(16)}`;
  return <button type="button" onClick={() => openFilePanel({ id: `memory:${mod.base}:${mod.size}`, component: "memory", title: `${mod.name}: ${mod.base}`, params: { address: mod.base, size: mod.size } })} title={`${t("modules_memory")}: ${range}`} className="block truncate font-mono text-xs text-muted-foreground hover:text-foreground hover:underline">{range}</button>;
}

function ModulePath({ mod }: { mod: ModuleInfo }) {
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  return <button type="button" title={`${t("modules_reveal")}: ${mod.path}`} className="block max-w-full truncate text-left text-xs text-muted-foreground hover:text-foreground hover:underline" onClick={() => openSingletonPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path: mod.path.slice(0, mod.path.lastIndexOf("/")) || "/", reveal: mod.name, request: crypto.randomUUID() } })}>{mod.path}</button>;
}

export function ModulesPanel() {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const { platform } = useSession();
  const [search, setSearch] = useState("");
  const scrollRef = useRef<HTMLDivElement>(null);
  const { data: modules = [], isLoading, isFetching, error, refetch } = usePlatformQuery(["modules"], (api) => api.symbol.modules());
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return modules.filter((mod) => mod.name.toLowerCase().includes(query) || mod.path.toLowerCase().includes(query));
  }, [modules, search]);
  const virtualizer = useVirtualizer({ count: filtered.length, getScrollElement: () => scrollRef.current, estimateSize: () => 76, overscan: 5 });
  const keys = useList(scrollRef, { count: filtered.length, scroll: (index) => virtualizer.scrollToIndex(index) });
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
          return <div key={row.key} className="absolute left-0 top-0 w-full border-b border-border/40 px-3 hover:bg-muted/40 focus-within:bg-muted/40" style={{ height: row.size, transform: `translateY(${row.start}px)` }}>
            <div className="flex h-7 items-center gap-2"><button type="button" data-nav-index={row.index} title={mod.path} className="min-w-0 flex-1 truncate text-left text-[13px] hover:text-primary" onClick={() => openFilePanel({ id: `module:${mod.path}`, component: platform === Platform.Droid ? "moduleSymbols" : "moduleRuntime", title: mod.name, params: { path: mod.path } })}>{mod.name}</button>
              <DropdownMenu><DropdownMenuTrigger render={<Button variant="ghost" size="icon-xs" data-nav-index={row.index} aria-label={`${t("actions")}: ${mod.name}`} />}><MoreHorizontal /></DropdownMenuTrigger><DropdownMenuContent align="end" className="min-w-48"><ModuleActions mod={mod} /></DropdownMenuContent></DropdownMenu>
            </div>
            <div className="flex h-5 min-w-0 items-center gap-2"><ModuleRange mod={mod} /></div>
            <ModulePath mod={mod} />
          </div>;
        })}
      </div>}
    </div>
  </div>;
}
