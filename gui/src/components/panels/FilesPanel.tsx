import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { DirectoryTree } from "../tabs/DirectoryTree";
import { Tabs, TabsList, TabsTrigger } from "../ui/tabs";
import { Checkbox } from "../ui/checkbox";
import { useSession, Status } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { usePlatformQuery } from "@/lib/queries";

export function FilesPanel({ location }: { location?: string }) {
  const { t } = useTranslation();
  const { platform, mode, fruity, droid, status } = useSession();
  const { openSingletonPanel } = useDock();
  const api = platform === "droid" ? droid : fruity;
  const { data: roots, error } = usePlatformQuery(["fileRoots"], () => api!.fs.roots());
  const [root, setRoot] = useState("home");
  const [hidden, setHidden] = useState(false);
  const [path, setPath] = useState<string | null>(null);
  useEffect(() => {
    if (!roots || !location?.startsWith("/")) return;
    setRoot(location === roots.bundle || location.startsWith(roots.bundle + "/") ? "bundle" : "home");
    setPath(location);
  }, [location, roots]);
  const load = useCallback((path: string) => api!.fs.ls(path), [api]);
  const open = (path: string) => {
    setPath(path);
    openSingletonPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path, tree: false, request: crypto.randomUUID() } });
  };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex min-h-9 shrink-0 flex-wrap items-center border-b">
    <Tabs className="min-w-0 flex-1" value={root} onValueChange={(value) => { setRoot(value); if (roots) open(value === "home" ? roots.home : roots.bundle); }}>
      <TabsList variant="line" className="h-9 w-full"><TabsTrigger value="home" className="flex-1">{t("home")}</TabsTrigger>{mode === "app" && <TabsTrigger value="bundle" className="flex-1">{platform === "droid" ? "APK" : t("bundle")}</TabsTrigger>}</TabsList>
    </Tabs>
    <label className="flex h-8 shrink-0 items-center gap-1.5 px-2 text-xs text-muted-foreground"><Checkbox checked={hidden} onCheckedChange={(value) => setHidden(value === true)} />{t("show_hidden_files")}</label>
    </div>
    {error && <p role="alert" className="p-3 text-xs text-destructive">{error.message}</p>}
    <div className="min-h-0 flex-1">{roots && <DirectoryTree key={root} root={root === "home" ? "~" : "!"} rootPath={root === "home" ? roots.home : roots.bundle} apiReady={status === Status.Ready && !!api} showHidden={hidden} loadDirectory={load} onDirectorySelect={open} currentPath={path} />}</div>
  </div>;
}
