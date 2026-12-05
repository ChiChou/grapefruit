import { viewKey } from "@/lib/analysis/follow";
import { Activity, createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { DockviewDefaultTab, DockviewReact, type DockviewApi, type DockviewReadyEvent, type IDockviewHeaderActionsProps, type IDockviewPanelHeaderProps, type IDockviewPanelProps } from "dockview";
import { key as defaultKey, same } from "@/lib/analysis/model";
import type { Location } from "@/lib/analysis/types";

interface Params { tab: Location }
interface Context {
  controls?: ReactNode;
  pinHex: boolean;
  linked: boolean;
  close(tab: Location): void;
  render(tab: Location, toolbar: HTMLElement | null): ReactNode;
  toolbars: Map<string, HTMLElement>;
  visited: Set<string>;
  bind(group: string, panel: string | undefined, element: HTMLElement | null): void;
}

const AnalysisContext = createContext<Context | null>(null);
const useAnalysis = () => {
  const value = useContext(AnalysisContext);
  if (!value) throw new Error("Analysis dock is unavailable");
  return value;
};


function Panel({ params, api }: IDockviewPanelProps<Params>) {
  const context = useAnalysis();
  const [title, setTitle] = useState(api.title);
  const [visible, setVisible] = useState(api.isVisible);
  useEffect(() => {
    const titleDisposable = api.onDidTitleChange((event) => setTitle(event.title));
    const visibilityDisposable = api.onDidVisibilityChange((event) => setVisible(event.isVisible));
    setVisible(api.isVisible);
    return () => { titleDisposable.dispose(); visibilityDisposable.dispose(); };
  }, [api]);
  const content = context.visited.has(api.id) ? context.render(params.tab, visible ? context.toolbars.get(api.id) ?? null : null) : null;
  const suspend = context.linked || context.pinHex && ["functions:disassembly", "bytes"].includes(defaultKey(params.tab));
  return <div role="tabpanel" aria-label={title} hidden={!visible} className="h-full min-h-0 overflow-hidden">{suspend ? <Activity mode={visible ? "visible" : "hidden"}>{content}</Activity> : content}</div>;
}

function Tab(props: IDockviewPanelHeaderProps<Params>) {
  const context = useAnalysis();
  const fixed = defaultKey(props.params.tab) === "functions:disassembly" || (context.pinHex && defaultKey(props.params.tab) === "bytes");
  const [selected, setSelected] = useState(props.api.isActive);
  useEffect(() => {
    const disposable = props.containerApi.onDidActivePanelChange((panel) => setSelected(panel?.api.id === props.api.id));
    return () => disposable.dispose();
  }, [props.api.id, props.containerApi]);
  return <DockviewDefaultTab {...props} role="tab" aria-selected={selected} hideClose={fixed} closeActionOverride={() => { if (!fixed) context.close(props.params.tab); }} />;
}

function Actions({ activePanel, group }: IDockviewHeaderActionsProps) {
  const { bind, controls } = useAnalysis();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    bind(group.id, activePanel?.id, ref.current);
    return () => bind(group.id, undefined, null);
  }, [activePanel?.id, bind, group.id]);
  return <div className="flex h-full min-w-0 items-center">{group.api.isActive && controls}<div key={activePanel?.id} ref={ref} className="flex h-full items-center gap-1 px-1" /></div>;
}

export function AnalysisTabs({ scope, controls, pinHex = false, linked = false, tabs, active, label, select, close, children }: {
  scope: string;
  controls?: ReactNode;
  pinHex?: boolean;
  linked?: boolean;
  tabs: Location[];
  active: Location;
  label(tab: Location): string;
  select(tab: Location): void;
  close(tab: Location): void;
  children(tab: Location, toolbar: HTMLElement | null): ReactNode;
}) {
  const key = useCallback((tab: Location) => linked ? viewKey(tab) : defaultKey(tab), [linked]);
  const panelId = useCallback((tab: Location) => `analysis:${key(tab)}`, [key]);
  const [api, setApi] = useState<DockviewApi | null>(null);
  const [toolbars, setToolbars] = useState(new Map<string, HTMLElement>());
  const [visited, setVisited] = useState(() => new Set([panelId(active)]));
  const groups = useRef(new Map<string, string>());
  const syncing = useRef(false);
  const selectRef = useRef(select);
  const activeRef = useRef(active);
  const tabsRef = useRef(tabs);
  const labelRef = useRef(label);
  selectRef.current = select;
  activeRef.current = active;
  tabsRef.current = tabs;
  labelRef.current = label;
  const tabKeys = tabs.map(key).join("\0");
  const tabLocations = tabs.map((tab) => tab.item ?? "").join("\0");
  const tabTitles = tabs.map(label).join("\0");
  const activeKey = key(active);
  const bind = useCallback((group: string, panel: string | undefined, element: HTMLElement | null) => {
    setToolbars((previous) => {
      const old = groups.current.get(group);
      if (old === panel && (!panel || previous.get(panel) === element)) return previous;
      const next = new Map(previous);
      if (old) next.delete(old);
      if (panel && element) { groups.current.set(group, panel); next.set(panel, element); }
      else groups.current.delete(group);
      return next;
    });
  }, []);
  const context = useMemo<Context>(() => ({ controls, pinHex, linked, close, render: children, toolbars, visited, bind }), [controls, pinHex, linked, bind, children, close, toolbars, visited]);
  const components = useMemo(() => ({ analysis: Panel }), []);
  const ready = useCallback(({ api }: DockviewReadyEvent) => {
    syncing.current = true;
    try {
      const saved = localStorage.getItem(`binary-dock-v1:${scope}`);
      if (saved) api.fromJSON(JSON.parse(saved));
    } catch { api.clear(); }
    setVisited((previous) => new Set([...previous, ...api.panels.filter((panel) => panel.api.isVisible).map((panel) => panel.id)]));
    setApi(api);
  }, [scope]);

  useEffect(() => {
    if (!api) return;
    const save = () => { try { localStorage.setItem(`binary-dock-v1:${scope}`, JSON.stringify(api.toJSON())); } catch { /* Layout persistence is optional. */ } };
    const listener = api.onDidLayoutChange(save);
    const active = api.onDidActivePanelChange(save);
    return () => { listener.dispose(); active.dispose(); };
  }, [api, scope]);

  useEffect(() => {
    if (!api) return;
    const disposable = api.onDidActivePanelChange((panel) => {
      if (syncing.current) return;
      const tab = panel?.params?.tab as Location | undefined;
      if (panel) setVisited((previous) => previous.has(panel.id) ? previous : new Set([...previous, panel.id]));
      if (tab && key(tab) !== key(activeRef.current)) selectRef.current(tab);
    });
    return () => disposable.dispose();
  }, [api, key]);

  useEffect(() => { setVisited((previous) => previous.has(panelId(active)) ? previous : new Set([...previous, panelId(active)])); }, [active, panelId]);

  useEffect(() => {
    const closeActive = (event: KeyboardEvent) => {
      const w = event.code === "KeyW" || event.key.toLowerCase() === "w" || event.key.toLowerCase() === "keyw";
      if (event.defaultPrevented || !event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || !w || (key(activeRef.current) === "functions:disassembly" || (pinHex && key(activeRef.current) === "bytes"))) return;
      event.preventDefault();
      event.stopPropagation();
      close(activeRef.current);
    };
    window.addEventListener("keydown", closeActive, true);
    return () => window.removeEventListener("keydown", closeActive, true);
  }, [close, pinHex, key]);

  useEffect(() => {
    if (!api) return;
    syncing.current = true;
    const documents = tabsRef.current;
    const wanted = new Set(documents.map(panelId));
    for (const tab of documents) {
      const id = panelId(tab);
      const title = labelRef.current(tab);
      const panel = api.getPanel(id);
      if (panel) {
        panel.api.setTitle(title);
        const previous = panel.params?.tab as Location | undefined;
        if (!previous || !same(previous, tab)) panel.api.updateParameters({ tab });
      }
      else api.addPanel({ id, component: "analysis", title, params: { tab }, renderer: "always" });
    }
    for (const panel of api.panels) if (panel.id.startsWith("analysis:") && !wanted.has(panel.id)) api.removePanel(panel);
    const target = api.getPanel(panelId(activeRef.current)) ?? api.getPanel("analysis:functions:disassembly") ?? api.panels[0];
    if (target && api.activePanel?.id !== target.id) target.api.setActive();
    queueMicrotask(() => { syncing.current = false; });
  }, [activeKey, api, tabKeys, tabLocations, tabTitles, panelId]);

  return <AnalysisContext.Provider value={context}><div className="h-full min-h-0"><DockviewReact theme={{ name: "app", className: "dockview-theme-app" }} components={components} defaultRenderer="always" defaultTabComponent={Tab} rightHeaderActionsComponent={Actions} onReady={ready} /></div></AnalysisContext.Provider>;
}
