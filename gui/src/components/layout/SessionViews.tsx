import { useLayoutEffect, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { useTranslation } from "react-i18next";
import { Platform, useSession } from "@/context/SessionContext";
import { RuntimeGate } from "@/context/RuntimeContext";
import { routes, required } from "@/lib/workspace";
import { ErrorBoundary } from "../shared/ErrorBoundary";
import { FruityHandlesTab } from "../tabs/FruityHandlesTab";
import { FruityInfoPlistTab } from "../tabs/FruityInfoPlistTab";
import { FruityEntitlementsTab } from "../tabs/FruityEntitlementsTab";
import {
  ModuleImportsTab,
  ModuleSectionsTab,
  ModuleClassesTab,
  ModuleSymbolsTab,
  ModuleExportedTab,
} from "../tabs/ModuleViewTabs";
import { FruityClassDetailTab } from "../tabs/FruityClassDetailTab";
import { FruityClassDumpTab } from "../tabs/FruityClassDumpTab";
import { DroidClassDetailTab } from "../tabs/DroidClassDetailTab";
import { FruityBinaryCookieTab } from "../tabs/FruityBinaryCookieTab";
import { FruityKeychainTab } from "../tabs/FruityKeychainTab";
import { FruityUIDumpTab } from "../tabs/FruityUIDumpTab";
import { MemoryPreviewTab } from "../tabs/MemoryPreviewTab";
import { MemoryScanTab } from "../tabs/MemoryScanTab";
import { FruityWebViewTab } from "../tabs/FruityWebViewTab";
import { FruityJSCTab } from "../tabs/FruityJSCTab";
import { FruityUserDefaultsTab } from "../tabs/FruityUserDefaultsTab";
import { HomeTab } from "../tabs/HomeTab";
import { DisassemblyTab } from "../tabs/DisassemblyTab";
import { FruityNSURLTab } from "../tabs/FruityNSURLTab";
import { FlutterTab } from "../tabs/FlutterTab";
import { JNITab } from "../tabs/DroidJNITab";
import { DroidHandlesTab } from "../tabs/DroidHandlesTab";
import { DroidKeystoreTab } from "../tabs/DroidKeystoreTab";
import { DroidManifestTab } from "../tabs/DroidManifestTab";
import { DroidProvidersTab } from "../tabs/DroidProvidersTab";
import { FruityXPCTab } from "../tabs/FruityXPCTab";
import { ReactNativeTab } from "../tabs/ReactNativeTab";
import { PrivacyTab } from "../tabs/PrivacyTab";
import { DroidHttpTab } from "../tabs/DroidHttpTab";
import { DroidResourcesTab } from "../tabs/DroidResourcesTab";
import { DroidWebViewTab } from "../tabs/DroidWebViewTab";
import { ChecksecTab } from "../tabs/ChecksecTab";
import { CryptoTab } from "../tabs/CryptoTab";
import { Il2CppClassDetailTab } from "../tabs/Il2CppClassDetailTab";
import { Il2CppClassDumpTab } from "../tabs/Il2CppClassDumpTab";
import { BinaryOverviewTab } from "../tabs/BinaryOverviewTab";
import { MemoryMapsTab } from "../tabs/MemoryMapsTab";
import { BinariesTab } from "../tabs/BinariesTab";
import { R2SearchTab } from "../tabs/R2SearchTab";
import { TypeEditorTab } from "../tabs/TypeEditorTab";
import { XrefGraphTab } from "../tabs/XrefGraphTab";
import { BookmarksTab } from "../tabs/BookmarksTab";
import { R2GraphTab } from "../tabs/R2GraphTab";
import { R2HexTab } from "../tabs/R2HexTab";
import { R2DisasmTab } from "../tabs/R2DisasmTab";
import { ModulesPanel } from "../panels/ModulesPanel";
import { FruityClassesPanel } from "../panels/FruityClassesPanel";
import { DroidClassesPanel } from "../panels/DroidClassesPanel";
import { FruityURLSchemesPanel } from "../panels/FruityURLSchemesPanel";
import { DroidURLSchemesPanel } from "../panels/DroidURLSchemesPanel";
import { FruityDevicePanel } from "../panels/FruityDevicePanel";
import { DroidDevicePanel } from "../panels/DroidDevicePanel";
import { DroidComponentsPanel } from "../panels/DroidComponentsPanel";
import { FruityPluginsPanel } from "../panels/FruityPluginsPanel";
import { Navigate } from "react-router";
import { Il2CppPanel } from "../panels/Il2CppPanel";

const views = {
    home: HomeTab,
    handles: FruityHandlesTab,
    infoPlist: FruityInfoPlistTab,
    entitlements: FruityEntitlementsTab,
    moduleImports: ModuleImportsTab,
    moduleSections: ModuleSectionsTab,
    moduleClasses: ModuleClassesTab,
    moduleSymbols: ModuleSymbolsTab,
    moduleExported: ModuleExportedTab,
    classDetail: FruityClassDetailTab,
    classDump: FruityClassDumpTab,
    javaClassDetail: DroidClassDetailTab,
    binaryCookie: FruityBinaryCookieTab,
    keychain: FruityKeychainTab,
    uiDump: FruityUIDumpTab,
    memory: MemoryPreviewTab,
    memoryScan: MemoryScanTab,
    webview: FruityWebViewTab,
    jsc: FruityJSCTab,
    userdefaults: FruityUserDefaultsTab,
    disassembly: DisassemblyTab,
    nsurl: FruityNSURLTab,
    flutterChannels: () => <RuntimeGate runtime="flutter"><FlutterTab /></RuntimeGate>,
    jni: JNITab,
    droidHandles: DroidHandlesTab,
    keystore: DroidKeystoreTab,
    droidManifest: DroidManifestTab,
    droidProviders: DroidProvidersTab,
    xpc: FruityXPCTab,
    reactNative: () => <RuntimeGate runtime="reactNative"><ReactNativeTab /></RuntimeGate>,
    privacy: PrivacyTab,
    droidHttp: DroidHttpTab,
    droidResources: DroidResourcesTab,
    droidWebview: DroidWebViewTab,
    checksec: ChecksecTab,
    crypto: CryptoTab,
    il2cppClassDetail: (props: React.ComponentProps<typeof Il2CppClassDetailTab>) => <RuntimeGate runtime="il2cpp"><Il2CppClassDetailTab {...props} /></RuntimeGate>,
    il2cppClassDump: (props: React.ComponentProps<typeof Il2CppClassDumpTab>) => <RuntimeGate runtime="il2cpp"><Il2CppClassDumpTab {...props} /></RuntimeGate>,
    binaryOverview: BinaryOverviewTab,
    memoryMaps: MemoryMapsTab,
    binaries: BinariesTab,
    r2Search: R2SearchTab,
    typeEditor: TypeEditorTab,
    xrefGraph: XrefGraphTab,
    bookmarks: BookmarksTab,
    r2Graph: R2GraphTab,
    r2Hex: R2HexTab,
    r2Disasm: R2DisasmTab,
};
const fruityOnly = new Set(["handles", "infoPlist", "entitlements", "classDetail", "classDump", "binaryCookie", "keychain", "uiDump", "webview", "jsc", "userdefaults", "nsurl", "xpc"]);
const droidOnly = new Set(["javaClassDetail", "droidHandles", "keystore", "droidManifest", "droidProviders", "droidHttp", "droidResources", "droidWebview", "jni"]);

interface Entry { path: string; search: string }
const family = (path: string) => ["modules", "classes", "il2cpp"].includes(path.split("/")[0]) ? path.split("/")[0] : path;

function Retained({ active, children, className = "" }: { active: boolean; children: React.ReactNode; className?: string }) {
  const root = useRef<HTMLDivElement>(null);
  const scroll = useRef<Array<[HTMLElement, number, number]>>([]);
  useLayoutEffect(() => {
    const host = root.current;
    if (active) {
      for (const [element, top, left] of scroll.current) { element.scrollTop = top; element.scrollLeft = left; }
    }
    return () => {
      if (active && host) scroll.current = [host, ...host.querySelectorAll<HTMLElement>("*")].filter((element) => element.scrollTop || element.scrollLeft).map((element) => [element, element.scrollTop, element.scrollLeft]);
    };
  }, [active]);
  return <div ref={root} hidden={!active} className={`h-full min-h-0 ${className}`}>{children}</div>;
}

function View({ entry }: { entry: Entry }) {
  const { t } = useTranslation();
  const { platform } = useSession();
  const { path } = entry;
  const search = new URLSearchParams(entry.search);
  const params: Record<string, string | number> = Object.fromEntries(search);
  if (search.has("size")) params.size = Number(search.get("size"));
  const match = Object.entries(routes).find(([, route]) => route === path)?.[0];
  const component = match && !(platform === Platform.Droid ? fruityOnly : droidOnly).has(match) ? match : undefined;
  const droid = platform === Platform.Droid;
  const primary = path === "home" || path === "general" ? <HomeTab /> : path === "urls" ? droid ? <DroidURLSchemesPanel /> : <FruityURLSchemesPanel /> : path === "device" ? droid ? <DroidDevicePanel /> : <FruityDevicePanel /> : path === "extensions" && !droid ? <FruityPluginsPanel /> : path === "components" && droid ? <DroidComponentsPanel /> : path === "threads" ? <Navigate to="../home" replace /> : null;
  const Component = component && component in views ? views[component as keyof typeof views] : undefined;
  const missing = (required[component ?? ""] ?? []).some((key) => !params[key]);
  return <ErrorBoundary>{primary ?? (Component && !missing ? <Component params={params as never} /> : ["modules", "classes", "il2cpp"].includes(path) ? <div className="flex h-full items-center justify-center text-xs text-muted-foreground">{t("select_item")}</div> : <div className="p-4 text-sm text-muted-foreground">{t("no_content")} · <Link to="../home" className="underline">{t("home")}</Link></div>)}</ErrorBoundary>;
}

export function SessionViews() {
  const { platform } = useSession();
  const path = useParams()["*"] ?? "home";
  const [search] = useSearchParams();
  const value = search.toString();
  const key = `${path}?${value}`;
  const [entries, setEntries] = useState<Record<string, Entry>>({});
  if (path !== "files" && !entries[key]) setEntries((old) => ({ ...old, [key]: { path, search: value } }));
  const sections = [...new Set(Object.values(entries).map((entry) => family(entry.path)))];
  return <>{sections.map((section) => {
    const picker = section === "modules" ? <ModulesPanel /> : section === "classes" ? platform === Platform.Droid ? <DroidClassesPanel /> : <FruityClassesPanel /> : section === "il2cpp" ? <RuntimeGate runtime="il2cpp"><Il2CppPanel /></RuntimeGate> : null;
    return <Retained key={section} active={family(path) === section} className="flex">
      {picker && <aside className="w-80 max-w-[40%] shrink-0 overflow-hidden border-r bg-sidebar/20">{picker}</aside>}
      <div className="min-w-0 flex-1">{Object.entries(entries).filter(([, entry]) => family(entry.path) === section).map(([id, entry]) => <Retained key={id} active={id === key} className="overflow-auto"><View entry={entry} /></Retained>)}</div>
    </Retained>;
  })}</>;
}
