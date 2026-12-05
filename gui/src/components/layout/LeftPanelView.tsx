import { SiReact } from "@icons-pack/react-simple-icons";
import type { ArtifactPanel } from "./ArtifactPanels";
import { ErrorBoundary } from "../shared/ErrorBoundary";
import { FilesPanel } from "../panels/FilesPanel";
import { useRef, useState } from "react";
import { FileCode, FolderSearch, ScanLine, Info } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useSession } from "@/context/SessionContext";
import { useRuntimes } from "@/context/RuntimeContext";
import { getRouteFeatures, getPanelFeatures } from "@/lib/features";
import { useDock } from "@/context/DockContext";
import { useList } from "@/lib/use-list";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { ModulesPanel } from "../panels/ModulesPanel";
import { DroidClassesPanel } from "../panels/DroidClassesPanel";
import { RuntimeClassesPanel } from "../panels/RuntimeClassesPanel";
import { FruityURLSchemesPanel } from "../panels/FruityURLSchemesPanel";
import { DroidURLSchemesPanel } from "../panels/DroidURLSchemesPanel";
import { FruityPluginsPanel } from "../panels/FruityPluginsPanel";
import { DroidComponentsPanel } from "../panels/DroidComponentsPanel";
import { HooksPanel } from "../panels/HooksPanel";
import { RuntimeGate } from "@/context/RuntimeContext";
import { FlutterPanel } from "../panels/FlutterPanel";
import { ReactNativePanel } from "../panels/ReactNativePanel";
import { Il2CppPanel } from "../panels/Il2CppPanel";
import { PanelActionTarget } from "../shared/PanelActions";

const runtime = new Set(["objcRuntime", "swiftBrowser", "classes", "modules", "uiDump", "dyldCache", "il2cpp", "jsc", "webview", "droidWebview", "reactNative", "flutterChannels", "handles", "droidHandles", "memoryRegions", "memory"]);
const storage = new Set(["appResources", "files", "assetCatalog", "apkBrowser", "binaryCookie", "userdefaults", "keychain", "keystore", "droidResources", "droidProviders"]);
const monitors = new Set(["nsurl", "droidHttp", "xpc", "crypto", "privacy", "jni", "droidUIEvents"]);
const foundation = new Set(["expression"]);
export const groupFor = (tool: string) => foundation.has(tool) ? "foundation" : runtime.has(tool) ? "runtime" : storage.has(tool) ? "storage" : monitors.has(tool) ? "monitor" : "target";

const activityOrder = ["inspect", "files", "classes", "modules", "hooks", "swift", "il2cpp", "flutter", "react-native", "components", "urls", "extensions"];

export function ActivityBar({ selected, visible, select, artifacts = [], selectArtifact }: { selected: string; visible: boolean; select(tool: string): void; artifacts?: ArtifactPanel[]; selectArtifact?(panel: ArtifactPanel): void }) {
  const { t } = useTranslation();
  const { platform, mode } = useSession();
  const runtimes = useRuntimes();
  const ref = useRef<HTMLElement>(null);
  const keys = useList(ref, { selector: "button" });
  const items = [
    { route: "inspect", label: "home_inspect", icon: ScanLine },
    { route: "files", label: "files", icon: FolderSearch },
    ...getRouteFeatures(platform, mode, runtimes).filter((item) => item.route !== "home"),
  ].sort((a, b) => activityOrder.indexOf(a.route) - activityOrder.indexOf(b.route));
  return <nav ref={ref} {...keys} aria-label={t("navigation")} className="native-chrome flex w-12 shrink-0 flex-col overflow-x-hidden overflow-y-auto border-r bg-sidebar py-1">
    {items.map((item) => <Tooltip key={item.route}><TooltipTrigger
      aria-label={t(item.label)} aria-pressed={selected === item.route && visible}
      onClick={() => select(item.route)}
      className="flex h-12 w-full shrink-0 items-center justify-center border-l-2 border-transparent text-muted-foreground hover:bg-muted/50 hover:text-foreground focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring aria-pressed:border-l-primary aria-pressed:bg-muted/60 aria-pressed:text-foreground"
    ><item.icon aria-hidden="true" className="size-6" /></TooltipTrigger><TooltipContent side="right" sideOffset={8} className="font-medium">{t(item.label)}</TooltipContent></Tooltip>)}
    {artifacts.length > 0 && <div role="separator" aria-label="Analysis workspaces" className="mx-3 my-2 border-t" />}
    {artifacts.map((panel, index) => <Tooltip key={panel.id}><TooltipTrigger aria-label={`Analyze ${panel.title}`} aria-pressed={selected === panel.id && visible} onClick={() => selectArtifact?.(panel)} style={{ color: panel.accent, borderLeftColor: selected === panel.id && visible ? panel.accent : "transparent" }} className="relative flex h-12 w-full shrink-0 items-center justify-center border-l-2 hover:bg-muted/50 aria-pressed:bg-muted/60 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring">{panel.kind === "hermes" ? <SiReact aria-hidden="true" className="size-6" /> : <FileCode aria-hidden="true" className="size-6" />}<span className="absolute bottom-1 right-1 text-[9px]">{index + 1}</span></TooltipTrigger><TooltipContent side="right">{panel.title} · Analysis</TooltipContent></Tooltip>)}
  </nav>;
}

function InspectPanel({ document }: { document?: string }) {
  const { t } = useTranslation();
  const { platform, mode } = useSession();
  const runtimes = useRuntimes();
  const { openSingletonPanel } = useDock();
  const ref = useRef<HTMLDivElement>(null);
  const keys = useList(ref, { selector: "button" });
  const features = [
    { id: "home", component: "home", label: "home", icon: Info, params: undefined },
    ...getPanelFeatures(platform, mode, runtimes).filter((item) => item.component !== "files"),
  ];
  return <div ref={ref} {...keys} className="h-full overflow-auto px-2 py-1">
    {["target", "foundation", "runtime", "storage", "monitor"].map((group) => {
      const items = features.filter((item) => groupFor(item.component) === group);
      if (!items.length) return null;
      return <section key={group} aria-label={t(`nav_${group}`)} className="mt-2 border-t border-border/40 pt-1 first:mt-0 first:border-0 first:pt-0">
        <h3 className="px-2 py-1.5 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">{t(`nav_${group}`)}</h3>
        {items.map((item) => <button key={item.id} type="button" aria-pressed={document === item.component}
          onClick={() => openSingletonPanel({ id: item.id, component: item.component, title: t(item.label), params: item.params })}
          className="flex min-h-7 w-full items-center gap-2 rounded-sm px-2 py-1 text-left text-xs text-muted-foreground hover:bg-muted/50 hover:text-foreground focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring aria-pressed:bg-muted/60 aria-pressed:text-foreground"
        ><item.icon aria-hidden="true" className="size-4 shrink-0" /><span className="min-w-0 truncate">{t(item.label)}</span></button>)}
      </section>;
    })}
  </div>;
}

export function ToolPanel({ tool, filePath, document }: { tool: string; filePath?: string; document?: string }) {
  const { t } = useTranslation();
  const { platform, mode, socket } = useSession();
  const runtimes = useRuntimes();
  const label = tool === "inspect" ? "home_inspect" : tool === "files" ? "files" : getRouteFeatures(platform, mode, runtimes).find((item) => item.route === tool)?.label;
  const active = label ? tool : "";
  const [actions, setActions] = useState<HTMLDivElement | null>(null);
  const [visited, setVisited] = useState<string[]>([]);
  if (active && !visited.includes(active)) setVisited((old) => [...old, active]);
  const panels: Record<string, React.ReactNode> = {
    inspect: <InspectPanel document={document} />,
    hooks: <HooksPanel />,
    flutter: <RuntimeGate runtime="flutter"><FlutterPanel /></RuntimeGate>,
    "react-native": <RuntimeGate runtime="reactNative"><ReactNativePanel /></RuntimeGate>,
    swift: <RuntimeClassesPanel runtime="swift" />,
    files: <FilesPanel location={filePath} />, modules: <ModulesPanel />, classes: platform === "droid" ? <DroidClassesPanel /> : <RuntimeClassesPanel runtime="objc" />,
    urls: platform === "droid" ? <DroidURLSchemesPanel /> : <FruityURLSchemesPanel />,
    extensions: <FruityPluginsPanel />, components: <DroidComponentsPanel />, il2cpp: <Il2CppPanel key={socket?.id} />,
  };
  return <aside aria-label={t(label ?? "tools")} className="flex h-full min-w-0 flex-col bg-sidebar/30">
    {label && <header className="flex h-9 shrink-0 items-center gap-2 pl-3 pr-2">
      <h2 className="min-w-0 flex-1 truncate text-[13px] font-semibold leading-5">{t(label)}</h2>
      <div ref={setActions} className="flex shrink-0 items-center gap-1" />
    </header>}
    {visited.map((name) => <div key={name} hidden={active !== name} className="min-h-0 flex-1 overflow-hidden"><PanelActionTarget.Provider value={active === name ? actions : null}><ErrorBoundary>{panels[name]}</ErrorBoundary></PanelActionTarget.Provider></div>)}
  </aside>;
}
