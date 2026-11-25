import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Navigate, Outlet, useLocation, useNavigate, useParams } from "react-router";
import { useTranslation } from "react-i18next";
import type { AddPanelOptions, DockviewApi, DockviewReadyEvent } from "dockview";
import type { PanelImperativeHandle } from "react-resizable-panels";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { RuntimeProvider, useRuntimes } from "@/context/RuntimeContext";
import { useSession } from "@/context/SessionContext";
import { DockContext } from "@/context/DockContext";
import { R2Provider } from "@/context/R2Context";
import { documents, destination, routes } from "@/lib/workspace";
import { getPanelFeatures, getRouteFeatures } from "@/lib/features";
import SessionProvider from "../providers/SessionProvider";
import { useTitle } from "./Shell";
import { ActivityBar } from "./LeftPanelView";
import { BottomPanelView } from "./BottomPanelView";
import { StatusBar } from "./StatusBar";
import { WorkspaceActions, WorkspaceActionsContext } from "./WorkspaceActions";
import { WorkspaceControls } from "./WorkspaceControls";
import { CommandPalette } from "./CommandPalette";
import { Shortcuts } from "./Shortcuts";
import { Documents } from "./Documents";

function WorkspaceContent() {
  const { t } = useTranslation();
  const { bundle, device, mode, pid, platform } = useSession();
  const params = useParams();
  const target = params.target!;
  const base = `/workspace/${platform}/${device}/${mode}/${encodeURIComponent(target)}`;
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  const route = pathname.slice(base.length + 1);
  const fileView = route === "files";
  const runtimes = useRuntimes();
  const component = Object.entries(routes).find(([, path]) => path === route)?.[0];
  const feature = getPanelFeatures(platform, mode, runtimes).find((item) => item.component === component);
  const primary = getRouteFeatures(platform, mode, runtimes).find((item) => route === item.route || route.startsWith(item.route + "/"));
  const title = route === "home" || route === "general" || !route ? t("home") : fileView ? t("files") : feature ? t(feature.label) : primary ? t(primary.label) : component ?? route;
  useTitle(bundle || String(pid ?? target));
  useEffect(() => { document.title = `Grapefruit - ${bundle || target}`; }, [bundle, target]);
  const [sidebarVisible, setSidebarVisible] = useState(() => localStorage.getItem("workspace-sidebar-visible") !== "false");
  const [bottomPanelVisible, setBottomPanelVisible] = useState(() => localStorage.getItem("workspace-bottom-panel-visible") === "true");
  const last = useRef<Record<string, string>>({});
  if (["modules", "classes", "il2cpp"].includes(route.split("/")[0])) last.current[route.split("/")[0]] = pathname + search;
  const [palette, setPalette] = useState(false);
  const bottom = useRef<PanelImperativeHandle>(null);
  useEffect(() => { localStorage.setItem("workspace-sidebar-visible", String(sidebarVisible)); }, [sidebarVisible]);
  useEffect(() => {
    localStorage.setItem("workspace-bottom-panel-visible", String(bottomPanelVisible));
    if (bottomPanelVisible) bottom.current?.expand(); else bottom.current?.collapse();
  }, [bottomPanelVisible]);
  useEffect(() => {
    function keydown(e: KeyboardEvent) {
      if (e.defaultPrevented || e.isComposing || e.repeat || e.altKey || e.shiftKey || !(e.metaKey || e.ctrlKey)) return;
      const key = e.key.toLowerCase();
      if (!["k", "b", "j"].includes(key)) return;
      e.preventDefault();
      if (key === "k") setPalette((v) => !v);
      if (key === "b") setSidebarVisible((v) => !v);
      if (key === "j") setBottomPanelVisible((v) => !v);
    }
    window.addEventListener("keydown", keydown);
    return () => window.removeEventListener("keydown", keydown);
  }, []);

  const [dock, setDock] = useState<DockviewApi | null>(null);
  const pending = useRef<AddPanelOptions[]>([]);
  const storageKey = `workspace-files-v2:${device}:${mode}:${target}`;
  const [filesMounted, setFilesMounted] = useState(fileView);
  useEffect(() => { if (fileView) setFilesMounted(true); }, [fileView]);
  const open = useCallback((options: AddPanelOptions) => {
    if (documents.has(options.component)) {
      if (dock) {
        const existing = dock.getPanel(options.id);
        if (existing) { if (options.params) existing.api.updateParameters(options.params); existing.api.setActive(); }
        else dock.addPanel(options);
      } else pending.current.push(options);
    }
    navigate(destination(base, options.component, options.params));
  }, [dock, navigate, base]);
  const onReady = useCallback(({ api }: DockviewReadyEvent) => {
    try {
      const saved = localStorage.getItem(storageKey);
      if (saved) api.fromJSON(JSON.parse(saved));
    } catch { api.clear(); }
    if (!api.getPanel("files_tab")) api.addPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path: platform === "fruity" && mode === "app" ? "~" : "/" } });
    for (const options of pending.current.splice(0)) {
      const existing = api.getPanel(options.id);
      if (existing) { if (options.params) existing.api.updateParameters(options.params); existing.api.setActive(); }
      else api.addPanel(options);
    }
    setDock(api);
    api.onDidLayoutChange(() => { localStorage.setItem(storageKey, JSON.stringify(api.toJSON())); });
  }, [storageKey, t, platform, mode]);
  const reset = useCallback(() => {
    setSidebarVisible(true); setBottomPanelVisible(false);
    navigate(`${base}/home`);
  }, [navigate, base]);
  const context = useMemo(() => ({ api: dock, openSingletonPanel: open, openFilePanel: open, resetLayout: reset }), [dock, open, reset]);
  return <R2Provider storageKey={`${device}:${mode}:${target}`}><DockContext.Provider value={context}>
    <WorkspaceActionsContext.Provider value={{ sidebarVisible, bottomPanelVisible, onToggleSidebar: () => setSidebarVisible((v) => !v), onTogglePanel: () => setBottomPanelVisible((v) => !v), onOpenCommandPalette: () => setPalette(true), onResetLayout: reset }}>
      <WorkspaceControls />
      <div className="flex h-full min-h-0">
        {sidebarVisible && <ActivityBar last={last.current} />}
        <div className="flex min-w-0 flex-1 flex-col">
          {!fileView && <header className="native-chrome flex h-9 shrink-0 items-center gap-3 border-b px-3">
            <h1 className="truncate text-[13px] font-medium">{title}</h1>
            <span className="min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground">{new URLSearchParams(search).get("path") ?? new URLSearchParams(search).get("className") ?? new URLSearchParams(search).get("name") ?? ""}</span>
            <WorkspaceActions />
          </header>}
          <ResizablePanelGroup orientation="vertical" className="min-h-0 flex-1" autoSaveId="workspace-bottom-split">
            <ResizablePanel id="view">
              <div hidden={fileView} className="h-full"><Outlet /></div>
              <div hidden={!fileView} className="h-full">{filesMounted && <Documents onReady={onReady} />}</div>
            </ResizablePanel>
            <ResizableHandle />
            <ResizablePanel id="bottom" panelRef={bottom} defaultSize={bottomPanelVisible ? "25%" : "0%"} minSize="10%" collapsible collapsedSize={0} onResize={(size) => setBottomPanelVisible(size.asPercentage > 0)}>
              <BottomPanelView />
            </ResizablePanel>
          </ResizablePanelGroup>
        </div>
      </div>
      <StatusBar />
      <CommandPalette open={palette} onOpenChange={setPalette} />
      <Shortcuts dock={dock} fileView={fileView} />
    </WorkspaceActionsContext.Provider>
  </DockContext.Provider></R2Provider>;
}

export function Workspace() {
  const { platform, device, mode, target, "*": view } = useParams();
  return <SessionProvider key={`${platform}:${device}:${mode}:${target}`}><RuntimeProvider>
    {!view && <Navigate to="home" replace />}
    <WorkspaceContent />
  </RuntimeProvider></SessionProvider>;
}
