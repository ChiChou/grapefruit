import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Search, FolderOpen, MoreHorizontal, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useDock } from "@/context/DockContext";
import { useFruityQuery } from "@/lib/queries";
import { LoadingRows } from "@/components/shared/Loading";
import { PanelActions } from "@/components/shared/PanelActions";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator } from "@/components/ui/dropdown-menu";

export function FruityPluginsPanel() {
  const { t } = useTranslation();
  const { openSingletonPanel, openFilePanel } = useDock();
  const [search, setSearch] = useState("");
  const { data: plugins = [], isLoading, isFetching, error, refetch } = useFruityQuery(["plugins"], (api) => api.plugins.list());
  const query = search.trim().toLowerCase();
  const filtered = plugins.filter((plugin) => [plugin.identifier, plugin.extensionPoint, plugin.displayName, plugin.path].some((value) => value.toLowerCase().includes(query)));
  async function copy(value: string) {
    try { await navigator.clipboard.writeText(value); }
    catch (error) { toast.error(String(error)); }
  }
  function browse(path: string) {
    openSingletonPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path, request: crypto.randomUUID() } });
  }
  function inspect(path: string, name: string) {
    const file = `${path}/Info.plist`;
    openFilePanel({ id: `preview-plist-${file}`, component: "plistPreview", title: `${name}: Info.plist`, params: { path: file } });
  }
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 items-center gap-2 border-b px-2 py-1.5">
      <div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label={t("search")} placeholder={t("search")} value={search} onChange={(e) => setSearch(e.target.value)} className="h-7 pl-7 text-xs" /></div>
      <PanelActions><Button variant="ghost" size="icon-xs" aria-label={t("refresh")} disabled={isFetching} onClick={() => void refetch()}><RefreshCw /></Button></PanelActions>
    </div>
    {error && <div role="alert" className="p-3 text-xs text-destructive">{error.message} <Button variant="ghost" size="xs" disabled={isFetching} onClick={() => void refetch()}>{t("retry")}</Button></div>}
    <div className="min-h-0 flex-1 overflow-auto">
      {isLoading ? <LoadingRows /> : !filtered.length ? <p className="p-4 text-xs text-muted-foreground">{query ? t("no_results") : t("no_extensions")}</p> : <div>{filtered.map((plugin) => <div key={plugin.identifier} className="group space-y-1 border-b border-border/40 px-3 py-2">
        <div className="flex items-center gap-1">
          <button type="button" disabled={plugin.path === "N/A"} className="min-w-0 flex-1 truncate text-left text-[13px] hover:text-primary disabled:text-muted-foreground" title="Inspect Info.plist" onClick={() => inspect(plugin.path, plugin.displayName)}>{plugin.displayName === "N/A" ? plugin.identifier.split(".").pop() : plugin.displayName}</button>
          <div className="flex shrink-0 opacity-0 focus-within:opacity-100 group-hover:opacity-100 has-[[data-popup-open]]:opacity-100">
            <Button variant="ghost" size="icon-xs" disabled={plugin.path === "N/A"} aria-label={`Browse ${plugin.identifier}`} title="Browse bundle" onClick={() => browse(plugin.path)}><FolderOpen /></Button>
            <DropdownMenu>
              <DropdownMenuTrigger render={<Button variant="ghost" size="icon-xs" aria-label={`${t("actions")}: ${plugin.identifier}`} />}><MoreHorizontal /></DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="min-w-48">
                <DropdownMenuItem disabled={plugin.path === "N/A"} onClick={() => inspect(plugin.path, plugin.displayName)}>Inspect Info.plist</DropdownMenuItem>
                <DropdownMenuItem disabled={plugin.path === "N/A"} onClick={() => browse(plugin.path)}>Browse bundle</DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => void copy(plugin.identifier)}>Copy bundle ID</DropdownMenuItem>
                <DropdownMenuItem disabled={plugin.path === "N/A"} onClick={() => void copy(plugin.path)}>Copy full path</DropdownMenuItem>
                <DropdownMenuItem disabled={plugin.extensionPoint === "N/A"} onClick={() => void copy(plugin.extensionPoint)}>Copy extension point</DropdownMenuItem>
                <DropdownMenuItem disabled={plugin.uuid === "N/A"} onClick={() => void copy(plugin.uuid)}>Copy UUID</DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
        <div className="truncate font-mono text-[11px] text-muted-foreground" title={plugin.identifier}>{plugin.identifier}</div>
        <div className="truncate text-xs text-muted-foreground" title={plugin.extensionPoint}>{plugin.extensionPoint}</div>
      </div>)}</div>}
    </div>
  </div>;
}
