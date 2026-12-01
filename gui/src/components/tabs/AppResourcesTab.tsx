import { useMemo, useState } from "react";
import { FolderOpen, RefreshCw, Search } from "lucide-react";
import type { Kind, Resource, Viewer } from "@agent/common/resources";
import { useFruityQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";

const categories: Record<Kind, string> = {
  intents: "App Intents", privacy: "Privacy manifests", snapshots: "Scene snapshots",
  settings: "Settings bundles", preferences: "Preferences", localization: "Localized strings",
  interface: "Nibs & storyboards", assets: "Asset catalogs", bundle: "Bundle metadata",
};
const components: Record<Viewer, string> = {
  text: "textEditor", plist: "plistPreview", xcprivacy: "xcprivacy", ktx: "ktxPreview",
  image: "imagePreview", nib: "nibPreview", car: "assetCatalog",
};
const descriptions: Record<Kind, string> = {
  intents: "App Intents metadata (.actionsdata and JSON/YAML) and Siri intent definitions in app, extension, and framework bundles.",
  privacy: "Bundled privacy declarations (.xcprivacy), including embedded SDKs. These are declarations, not the current permission grants.",
  snapshots: "Scene images and metadata in Library/SplashBoard/Snapshots and Library/Caches/Snapshots. Background the app, then refresh to look for new captures.",
  settings: "Settings.bundle preference pages, including Root.plist and child pages.",
  preferences: "On-disk Library/Preferences plists. Unsaved runtime preferences may differ; use UserDefaults to inspect the live values.",
  localization: "Strings and plural rules in bundle localization directories.",
  interface: "Compiled nibs and storyboard scenes in app and embedded bundles.",
  assets: "Compiled asset catalogs in app, extension, and resource bundles.",
  bundle: "Info.plist files in the app and embedded bundles.",
};

export function AppResourcesTab() {
  const { openFilePanel, openSingletonPanel } = useDock();
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState<Kind | "all">("all");
  const query = useFruityQuery(["app-resources"], (api) => api.resources.list(), { retry: false });
  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (query.data?.items ?? []).filter((item) => (kind === "all" || item.kind === kind) && `${item.relative} ${categories[item.kind]} ${item.origin}`.toLowerCase().includes(needle));
  }, [query.data, search, kind]);
  function open(item: Resource) {
    openFilePanel({ id: `preview-${item.viewer}-${item.path}`, component: components[item.viewer], title: item.path.split("/").pop()!, params: { path: item.path, writable: false } });
  }
  function browse(item: Resource) {
    openSingletonPanel({ id: "files_tab", component: "files", title: "Files", params: { path: item.path.slice(0, item.path.lastIndexOf("/")), request: crypto.randomUUID() } });
  }
  return <div className="flex h-full min-h-0 min-w-0 flex-col" aria-label="App Resources">
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-2">
      <div className="relative min-w-40 max-w-xl flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input aria-label="Search app resources" placeholder="Search names or paths" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-7 text-xs" /></div>
      <select aria-label="Resource category" value={kind} onChange={(event) => setKind(event.target.value as Kind | "all")} className="h-7 rounded border bg-background px-2 text-xs">
        <option value="all">All resources</option>
        {Object.entries(categories).map(([key, title]) => <option key={key} value={key}>{title}</option>)}
      </select>
      <Button variant="ghost" size="icon-sm" aria-label="Refresh app resources" disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} /></Button>
    </div>
    <p className="shrink-0 border-b px-3 py-2 text-xs text-muted-foreground">{kind === "all" ? "Known bundle resources, preferences, and scene caches. Select a file to open its viewer." : descriptions[kind]}</p>
    {query.error && <p role="alert" className="px-3 py-2 text-xs text-destructive">{query.error.message}</p>}
    {query.data?.truncated && <p role="status" className="px-3 py-2 text-xs text-amber-600 dark:text-amber-400">Discovery limit reached. This is a partial list; browse folders in Files for more resources.</p>}
    {!!query.data?.issues.length && <details className="shrink-0 border-b px-3 py-2 text-xs"><summary className="cursor-pointer">Some locations could not be read</summary>{query.data.issues.map((issue) => <p key={issue.path} className="mt-1 break-all text-muted-foreground">{issue.path}: {issue.message}</p>)}</details>}
    <div className="min-h-0 flex-1 overflow-auto">
      {query.isLoading ? <div role="status" className="flex items-center justify-center gap-2 p-8 text-xs text-muted-foreground"><Spinner className="size-4" />Discovering resources…</div> : <table aria-label="Discovered app resources" className="w-full text-left text-xs">
        <thead className="sticky top-0 z-10 bg-background text-muted-foreground"><tr className="border-b"><th className="px-3 py-2 font-medium">Name</th><th className="px-3 py-2 font-medium">Category</th><th className="px-3 py-2 font-medium">Location</th><th className="px-3 py-2 text-right font-medium">Size</th><th className="px-3 py-2 font-medium">Modified</th><th className="w-9"><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>{rows.map((item) => <tr key={item.path} className="border-b border-border/50 hover:bg-accent/50">
          <td className="max-w-72 px-3 py-1"><button type="button" className="block w-full truncate py-1 text-left font-mono hover:text-primary" title={item.path} onClick={() => open(item)}>{item.relative.split("/").pop()}</button></td>
          <td className="whitespace-nowrap px-3 py-1 text-muted-foreground">{categories[item.kind]}</td>
          <td className="max-w-96 truncate px-3 py-1 text-muted-foreground" title={item.path}>{item.origin}{item.relative.includes("/") ? ` / ${item.relative.slice(0, item.relative.lastIndexOf("/"))}` : ""}</td>
          <td className="whitespace-nowrap px-3 py-1 text-right tabular-nums text-muted-foreground">{item.size < 1024 ? `${item.size} B` : item.size < 1048576 ? `${(item.size / 1024).toFixed(1)} KB` : `${(item.size / 1048576).toFixed(1)} MB`}</td>
          <td className="whitespace-nowrap px-3 py-1 text-muted-foreground">{item.modified ? new Date(item.modified).toLocaleString() : "—"}</td>
          <td className="pr-2"><Button variant="ghost" size="icon-xs" aria-label={`Show ${item.relative} in Files`} title="Show in Files" onClick={() => browse(item)}><FolderOpen /></Button></td>
        </tr>)}</tbody>
      </table>}
      {!query.isLoading && !query.error && !rows.length && <p className="p-8 text-center text-xs text-muted-foreground">{search ? "No matching resources." : "No resources found in the checked locations."}</p>}
    </div>
  </div>;
}
