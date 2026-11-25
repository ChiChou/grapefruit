import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Search, Copy, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useDock } from "@/context/DockContext";
import { useFruityQuery } from "@/lib/queries";

export function FruityPluginsPanel() {
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  const [search, setSearch] = useState("");
  const { data: plugins = [], isLoading, isFetching, error, refetch } = useFruityQuery(["plugins"], (api) => api.plugins.list());
  const query = search.trim().toLowerCase();
  const filtered = plugins.filter((plugin) => [plugin.identifier, plugin.extensionPoint, plugin.displayName, plugin.path].some((value) => value.toLowerCase().includes(query)));
  async function copy(value: string) {
    try { await navigator.clipboard.writeText(value); }
    catch (error) { toast.error(String(error)); }
  }
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 items-center gap-2 border-b px-2 py-1.5">
      <div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label={t("search")} placeholder={t("search")} value={search} onChange={(e) => setSearch(e.target.value)} className="h-7 pl-7 text-xs" /></div>
      <span className="text-xs tabular-nums text-muted-foreground">{filtered.length} / {plugins.length}</span>
      <Button variant="ghost" size="icon-xs" data-action="refresh" title={t("reload")} aria-label={t("reload")} disabled={isFetching} onClick={() => void refetch()}><RefreshCw className={isFetching ? "animate-spin" : ""} /></Button>
    </div>
    {error && <div role="alert" className="p-3 text-xs text-destructive">{error.message}</div>}
    <div className="min-h-0 flex-1 overflow-auto">
      {isLoading ? <p className="p-4 text-xs text-muted-foreground">{t("loading")}</p> : !filtered.length ? <p className="p-4 text-xs text-muted-foreground">{query ? t("no_results") : t("no_extensions")}</p> : <div>{filtered.map((plugin) => <div key={plugin.identifier} className="space-y-1 border-b border-border/40 px-3 py-2">
        <div className="flex items-center gap-2"><span className="min-w-0 flex-1 truncate text-[13px]" title={plugin.identifier}>{plugin.displayName === "N/A" ? plugin.identifier.split(".").pop() : plugin.displayName}</span><Button variant="ghost" size="icon-xs" aria-label={`${t("copy")} · ${plugin.identifier}`} onClick={() => void copy(plugin.identifier)}><Copy /></Button></div>
        <div className="truncate font-mono text-[11px] text-muted-foreground" title={plugin.identifier}>{plugin.identifier}</div>
        <div className="truncate text-xs text-muted-foreground" title={plugin.extensionPoint}>{plugin.extensionPoint}</div>
        {plugin.path !== "N/A" && <div className="flex min-w-0 items-center gap-1"><button type="button" className="block w-full truncate text-left font-mono text-[11px] text-muted-foreground hover:text-foreground hover:underline" title={plugin.path} onClick={() => openSingletonPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path: plugin.path, request: crypto.randomUUID() } })}>{plugin.path}</button><Button variant="ghost" size="icon-xs" aria-label={`${t("copy")} · ${plugin.path}`} onClick={() => void copy(plugin.path)}><Copy /></Button></div>}
      </div>)}</div>}
    </div>
  </div>;
}
