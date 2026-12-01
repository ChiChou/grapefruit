import { panel as nativePanel, type View as NativeView } from "@/lib/disasm/panels";
import { TransferProvider } from "@/context/TransferContext";
import { URLProvider } from "@/context/URLContext";
import { useRepl } from "@/context/useRepl";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate, useParams } from "react-router";
import { useTranslation } from "react-i18next";
import type { AddPanelOptions, DockviewApi, DockviewReadyEvent } from "dockview";
import type { PanelImperativeHandle } from "react-resizable-panels";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { RuntimeProvider, useRuntimes } from "@/context/RuntimeContext";
import { useSession } from "@/context/SessionContext";
import { DockContext } from "@/context/DockContext";
import { R2Provider } from "@/context/R2Context";
import { required, routes, titles } from "@/lib/workspace";
import { getPanelFeatures } from "@/lib/features";
import SessionProvider from "../providers/SessionProvider";
import { useTitle } from "./Shell";
import { ActivityBar, ToolPanel } from "./LeftPanelView";
import { BottomPanelView } from "./BottomPanelView";
import { StatusBar } from "./StatusBar";
import { WorkspaceActionsContext } from "./WorkspaceActions";
import { WorkspaceControls } from "./WorkspaceControls";
import { CommandPalette } from "./CommandPalette";
import { Shortcuts } from "./Shortcuts";
import { canLeave } from "@/lib/close-document";
import { Documents } from "./Documents";

function WorkspaceContent() {
  const { t } = useTranslation();
  const { focusRequest, runRequest } = useRepl();
  const lastFocus = useRef(focusRequest);
  const lastRun = useRef(runRequest?.id);
  const { bundle, device, mode, pid, platform, fruity, droid } = useSession();
  const { target, "*": route = "" } = useParams();
  const base = `/workspace/${platform}/${device}/${mode}/${encodeURIComponent(target!)}`;
  const { search } = useLocation();
  const navigate = useNavigate();
  const runtimes = useRuntimes();
  useTitle(bundle || String(pid ?? target));
  const storageKey = `workspace-stage-v2:${platform}:${device}:${mode}:${target}`;
  const [legacyLayout] = useState(() => !localStorage.getItem(storageKey)
    && Object.keys(localStorage).some((key) => key.startsWith(`workspace-stage-v1:${device}:${mode}:${target}:`)));
  const [tool, setTool] = useState(() => {
    const saved = localStorage.getItem(`${storageKey}:tool`);
    return !saved || saved === "dyld-cache" ? "inspect" : saved;
  });
  const [activeDocument, setActiveDocument] = useState("home");
  const [sidebarVisible, setSidebarVisible] = useState(() => localStorage.getItem(`${storageKey}:sidebar`) !== "false");
  const [bottomPanelVisible, setBottomPanelVisible] = useState(() => localStorage.getItem(`${storageKey}:output`) === "true");
  const [palette, setPalette] = useState(false);
  const [dock, setDock] = useState<DockviewApi | null>(null);
  const [maximized, setMaximized] = useState(false);
  const [filePath, setFilePath] = useState<string | undefined>(() => localStorage.getItem(`${storageKey}:folder`) ?? undefined);
  const [canSplit, setCanSplit] = useState(false);
  const sidebar = useRef<PanelImperativeHandle>(null);
  const bottom = useRef<PanelImperativeHandle>(null);
  const pending = useRef<AddPanelOptions[]>([]);
  const lastPid = useRef(pid);
  if (pid !== undefined) lastPid.current = pid;
  const selectTool = useCallback((name: string) => {
    setTool(name); setSidebarVisible(true);
  }, []);
  const toggleTool = useCallback((name: string) => {
    if (name === tool && sidebarVisible) setSidebarVisible(false);
    else { setTool(name); setSidebarVisible(true); }
  }, [sidebarVisible, tool]);
  const open = useCallback((input: AddPanelOptions) => {
    const launch = (input: AddPanelOptions) => {
    if (["traceSummary", "r2Search", "typeEditor"].includes(input.component)) return;
    if (["memory", "disassembly", "xrefGraph", "reactNative", "reactNativeConsole", "flutterEngine"].includes(input.component)) input = { ...input, params: { ...input.params, workspacePid: lastPid.current } };
    const options = input.component === "files" ? { ...input, id: "files_tab", params: { ...input.params, tree: false } } : input;
    if (options.component === "files") { selectTool("files"); if (typeof options.params?.path === "string") setFilePath(options.params.path); }
    if (["modules", "classes", "swift", "il2cpp", "urls", "extensions", "components", "hooks", "flutter", "react-native"].includes(options.component)) { selectTool(options.component); return; }
    if (dock) {
      const existing = dock.getPanel(options.id);
      if (existing) { if (options.params) existing.api.updateParameters(options.params); existing.api.setActive(); }
      else dock.addPanel(options);
    } else pending.current.push(options);
    };
    if (input.component === "disassembly" && typeof input.params?.address === "string") {
      const rpc = platform === "droid" ? droid : fruity;
      if (rpc) {
        const process = lastPid.current;
        void rpc.memory.addressInfo(input.params.address).then((info) => {
          if (lastPid.current !== process) return;
          launch(info.module ? { ...input, ...nativePanel(info.module, (input.params?.view ?? "linear") as NativeView, input.params!.address, input.params?.name), params: { ...input.params, ...nativePanel(info.module, (input.params?.view ?? "linear") as NativeView, input.params!.address, input.params?.name).params } } : input);
        }).catch(() => { if (lastPid.current === process) launch(input); });
        return;
      }
    }
    launch(input);
  }, [dock, selectTool, platform, fruity, droid]);
  const onReady = useCallback(({ api }: DockviewReadyEvent) => {
    try {
      const saved = localStorage.getItem(storageKey) ?? localStorage.getItem(`workspace-stage-v1:${device}:${mode}:${target}:${lastPid.current}`);
      if (saved) api.fromJSON(JSON.parse(saved));
    } catch { api.clear(); }
    for (const panel of [...api.panels]) if (["assessment", "traceSummary", "xrefGraph", "r2Search", "typeEditor"].includes(panel.api.component)) panel.api.close();
    if (!api.getPanel("home")) api.addPanel({ id: "home", component: "home", title: t("home"), inactive: api.panels.length > 0 });
    for (const options of pending.current.splice(0)) {
      const existing = api.getPanel(options.id);
      if (existing) { if (options.params) existing.api.updateParameters(options.params); existing.api.setActive(); }
      else api.addPanel(options);
    }
    const save = () => {
      const layout = api.toJSON();
      for (const panel of Object.values(layout.panels)) {
        if (["memory", "disassembly", "xrefGraph", "reactNative", "reactNativeConsole", "flutterEngine"].includes(panel.contentComponent ?? "")) {
          panel.params = { workspacePid: lastPid.current, ...panel.params };
        }
      }
      localStorage.setItem(storageKey, JSON.stringify(layout));
      setCanSplit((api.activeGroup?.panels.length ?? 0) > 1);
      setActiveDocument(api.activePanel?.api.component ?? "");
      setMaximized(api.activePanel?.api.isMaximized() ?? false);
    };
    save();
    api.onDidLayoutChange(save);
    api.onDidActivePanelChange(save);
    api.onDidMaximizedGroupChange(() => setMaximized(api.activePanel?.api.isMaximized() ?? false));
    setDock(api);
  }, [storageKey, device, mode, target, t]);
  useEffect(() => {
    if (!dock || !route) return;
    if (["classes", "swift", "modules", "urls", "extensions", "components", "il2cpp", "hooks", "flutter", "react-native"].includes(route)) selectTool(route);
    else {
      const component = route === "files" ? "files" : route === "general" || route === "device" ? "home" : Object.entries(routes).find(([, path]) => path === route)?.[0];
      const values = Object.fromEntries(new URLSearchParams(search));
      if (component && !(required[component] ?? []).some((key) => !values[key])) {
        const feature = getPanelFeatures(platform, mode, runtimes).find((item) => item.component === component);
        const params: Record<string, unknown> = { ...feature?.params, ...values };
        if (values.size) params.size = Number(values.size);
        const subject = values.name || values.className || values.fullName || values.path?.split("/").pop();
        const title = titles[component] ? subject ? `${subject}: ${titles[component]}` : titles[component] : subject || (component === "files" ? t("file_browser") : t(feature?.label ?? component));
        open({ id: search ? `${component}:${search}` : feature?.id ?? component, component, title, params });
      }
    }
    navigate(base, { replace: true });
  }, [dock, route, search, selectTool, open, base, navigate, platform, mode, runtimes, t]);
  useEffect(() => { localStorage.setItem(`${storageKey}:tool`, tool); }, [storageKey, tool]);
  useEffect(() => { if (filePath) localStorage.setItem(`${storageKey}:folder`, filePath); }, [storageKey, filePath]);
  useEffect(() => {
    document.title = `Grapefruit - ${bundle || target}`;
  }, [bundle, target]);
  useEffect(() => {
    localStorage.setItem(`${storageKey}:sidebar`, String(sidebarVisible));
    if (sidebarVisible) sidebar.current?.expand(); else sidebar.current?.collapse();
  }, [sidebarVisible, storageKey]);
  useEffect(() => {
    localStorage.setItem(`${storageKey}:output`, String(bottomPanelVisible));
    if (bottomPanelVisible) bottom.current?.expand(); else bottom.current?.collapse();
  }, [bottomPanelVisible, storageKey]);
  useEffect(() => {
    const keydown = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || e.repeat || e.altKey || e.shiftKey || !(e.metaKey || e.ctrlKey)) return;
      const key = e.key.toLowerCase();
      if (!["k", "b", "j"].includes(key)) return;
      e.preventDefault();
      if (key === "k") setPalette((v) => !v);
      if (key === "b") setSidebarVisible((v) => !v);
      if (key === "j") setBottomPanelVisible((v) => !v);
    };
    window.addEventListener("keydown", keydown);
    return () => window.removeEventListener("keydown", keydown);
  }, []);
  useEffect(() => {
    if (lastFocus.current === focusRequest) return;
    lastFocus.current = focusRequest;
    setBottomPanelVisible(true);
  }, [focusRequest]);
  useEffect(() => {
    if (!runRequest || lastRun.current === runRequest.id) return;
    lastRun.current = runRequest.id;
    open({ id: "frida-console", component: "fridaConsole", title: "Console" });
  }, [open, runRequest]);
  const reset = useCallback(() => {
    if (!dock) return;
    for (const panel of dock.panels) {
      if (!canLeave(panel.view.content.element)) { panel.api.setActive(); return; }
    }
    dock.clear();
    pending.current = [];
    localStorage.removeItem(storageKey);
    localStorage.removeItem(`${storageKey}:folder`);
    setFilePath(undefined);
    setTool("inspect");
    setSidebarVisible(true);
    setBottomPanelVisible(false);
    sidebar.current?.resize("300px");
    bottom.current?.collapse();
    dock.addPanel({ id: "home", component: "home", title: t("home") });
  }, [dock, storageKey, t]);
  const split = (position: "right" | "bottom") => {
    const panel = dock?.activePanel;
    if (panel && panel.api.group.panels.length > 1) panel.api.moveTo({ group: panel.api.group, position });
  };
  const context = useMemo(() => ({ api: dock, openSingletonPanel: open, openFilePanel: open, resetLayout: reset }), [dock, open, reset]);
  return <R2Provider storageKey={`${device}:${mode}:${target}`}><DockContext.Provider value={context}><TransferProvider workspace={`${platform}:${device}:${mode}:${target}`}>
    <WorkspaceActionsContext.Provider value={{ sidebarVisible, bottomPanelVisible, onToggleSidebar: () => setSidebarVisible((v) => !v), onTogglePanel: () => setBottomPanelVisible((v) => !v), onOpenCommandPalette: () => setPalette(true), onResetLayout: reset, canSplit, onSplit: split, maximized, onMaximize: (target) => { const panel = target ?? dock?.activePanel; if (!panel) return; if (panel.api.isMaximized()) panel.api.exitMaximized(); else panel.api.maximize(); setMaximized(panel.api.isMaximized()); } }}>
      <WorkspaceControls />
      <div className="flex h-full min-h-0">
        <ActivityBar selected={tool} visible={sidebarVisible} select={toggleTool} />
        <ResizablePanelGroup orientation="horizontal" autoSaveId={`${storageKey}:sidebar-size`}>
          <ResizablePanel id="tools" panelRef={sidebar} defaultSize={sidebarVisible ? "300px" : "0px"} minSize="240px" maxSize="45%" collapsible collapsedSize={0} onResize={(size) => setSidebarVisible(size.inPixels > 0)}>
            <div hidden={!sidebarVisible} className="h-full"><ToolPanel tool={tool} filePath={filePath} document={activeDocument} /></div>
          </ResizablePanel>
          <ResizableHandle />
          <ResizablePanel id="stage" minSize="35%">
            <ResizablePanelGroup orientation="vertical" autoSaveId={`${storageKey}:output-size`}>
              <ResizablePanel id="documents" minSize="20%">
                <section aria-label={t("documents")} className="h-full min-w-0">{(!legacyLayout || lastPid.current !== undefined) && <Documents key={storageKey} onReady={onReady} />}</section>
              </ResizablePanel>
              <ResizableHandle />
              <ResizablePanel id="bottom" panelRef={bottom} defaultSize={bottomPanelVisible ? "25%" : "32px"} minSize="160px" collapsible collapsedSize="32px" onResize={(size) => setBottomPanelVisible(size.inPixels > 33)}>
                <BottomPanelView storageKey={`${storageKey}:output-tab`} collapsed={!bottomPanelVisible} onExpand={() => setBottomPanelVisible(true)} onToggle={() => setBottomPanelVisible((value) => !value)} />
              </ResizablePanel>
            </ResizablePanelGroup>
          </ResizablePanel>
        </ResizablePanelGroup>
      </div>
      <StatusBar />
      <CommandPalette open={palette} onOpenChange={setPalette} />
      <Shortcuts dock={dock} />
    </WorkspaceActionsContext.Provider>
  </TransferProvider></DockContext.Provider></R2Provider>;
}

export function Workspace() {
  const { platform, device, mode, target } = useParams();
  return <SessionProvider key={`${platform}:${device}:${mode}:${target}`}><RuntimeProvider><URLProvider><WorkspaceContent /></URLProvider></RuntimeProvider></SessionProvider>;
}
