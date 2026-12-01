import { DyldCacheTab } from "../tabs/DyldCacheTab";
import { ModuleGraphTab } from "../tabs/ModuleGraphTab";
import { BinaryLayoutTab } from "../tabs/BinaryLayoutTab";
import { ClassHierarchyTab } from "../tabs/ClassHierarchyTab";
import { ReactTrafficTab } from "../tabs/ReactTrafficTab";
import { DroidUIEventsTab } from "../tabs/DroidUIEventsTab";
import { UIEventsTab } from "../tabs/UIEventsTab";
import { DroidComponentMapTab } from "../tabs/DroidComponentMapTab";
import type { EvidenceSource } from "../shared/EvidenceSource";
import { useTranslation } from "react-i18next";
import { useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { Button } from "../ui/button";
import { RuntimeGate } from "@/context/RuntimeContext";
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
import { DroidClassDetailTab } from "../tabs/DroidClassDetailTab";
import { FruityBinaryCookieTab } from "../tabs/FruityBinaryCookieTab";
import { FruityKeychainItemTab } from "../tabs/FruityKeychainItemTab";
import { FruityKeychainTab } from "../tabs/FruityKeychainTab";
import { FruityUIDumpTab } from "../tabs/FruityUIDumpTab";
import { MemoryPreviewTab } from "../tabs/MemoryPreviewTab";
import { FruityWebViewTab } from "../tabs/FruityWebViewTab";
import { FruityJSCTab } from "../tabs/FruityJSCTab";
import { FruityUserDefaultsTab } from "../tabs/FruityUserDefaultsTab";
import { HomeTab } from "../tabs/HomeTab";
import { DisassemblyTab } from "../tabs/DisassemblyTab";
import { FruityNSURLTab } from "../tabs/FruityNSURLTab";
import { FlutterMethodChannelsTab } from "../tabs/FlutterMethodChannelsTab";
import { FlutterTab } from "../tabs/FlutterTab";
import { JNITab } from "../tabs/DroidJNITab";
import { DroidHandlesTab } from "../tabs/DroidHandlesTab";
import { DroidKeystoreTab } from "../tabs/DroidKeystoreTab";
import { DroidManifestTab } from "../tabs/DroidManifestTab";
import { DroidProvidersTab } from "../tabs/DroidProvidersTab";
import { FruityXPCTab } from "../tabs/FruityXPCTab";
import { ReactNativeTab, ReactNativeConsoleTab } from "../tabs/ReactNativeTab";
import { PrivacyTab } from "../tabs/PrivacyTab";
import { DroidHttpTab } from "../tabs/DroidHttpTab";
import { DroidResourcesTab } from "../tabs/DroidResourcesTab";
import { DroidWebViewTab } from "../tabs/DroidWebViewTab";
import { ChecksecTab } from "../tabs/ChecksecTab";
import { CryptoTab } from "../tabs/CryptoTab";
import { Il2CppClassDetailTab } from "../tabs/Il2CppClassDetailTab";
import { Il2CppClassDumpTab } from "../tabs/Il2CppClassDumpTab";
import { BinaryOverviewTab } from "../tabs/BinaryOverviewTab";
import { TimelineTab } from "../tabs/TimelineTab";
import { MemoryRegionsTab } from "../tabs/MemoryRegionsTab";
import { MemoryMapsTab } from "../tabs/MemoryMapsTab";
import { BinariesTab } from "../tabs/BinariesTab";
import { R2SearchTab } from "../tabs/R2SearchTab";
import { TypeEditorTab } from "../tabs/TypeEditorTab";
import { XrefGraphTab } from "../tabs/XrefGraphTab";
import { BookmarksTab } from "../tabs/BookmarksTab";
import { R2GraphTab } from "../tabs/R2GraphTab";
import { R2HexTab } from "../tabs/R2HexTab";
import { R2DisasmTab } from "../tabs/R2DisasmTab";
import { FridaConsoleTab } from "../tabs/FridaConsoleTab";
import { ExpressionTab } from "../tabs/ExpressionTab";
import { SwiftRuntimeTab } from "../tabs/SwiftRuntimeTab";
import { SwiftBrowserTab } from "../tabs/SwiftBrowserTab";
import { ModuleRuntimeTab } from "../tabs/ModuleRuntimeTab";
import { ObjCProtocolTab } from "../tabs/ObjCProtocolTab";
import { ObjCRuntimeTab } from "../tabs/ObjCRuntimeTab";
import { ReflectionBrowser } from "../shared/ReflectionBrowser";
import { AppResourcesTab } from "../tabs/AppResourcesTab";
export const views = {
    appResources: AppResourcesTab,
    traceSummary: () => null,
    dyldCache: DyldCacheTab,
    moduleGraph: ModuleGraphTab,
    binaryLayout: BinaryLayoutTab,
    classHierarchy: ClassHierarchyTab,
    home: HomeTab,
    timeline: TimelineTab,
    handles: FruityHandlesTab,
    infoPlist: FruityInfoPlistTab,
    entitlements: FruityEntitlementsTab,
    moduleImports: ModuleImportsTab,
    moduleSections: ModuleSectionsTab,
    moduleClasses: ModuleClassesTab,
    moduleRuntime: (props: React.ComponentProps<typeof ModuleRuntimeTab>) => <ReflectionBrowser><ModuleRuntimeTab {...props} /></ReflectionBrowser>,
    moduleSymbols: ModuleSymbolsTab,
    moduleExported: ModuleExportedTab,
    classDetail: FruityClassDetailTab,
    protocolDetail: ObjCProtocolTab,
    classDump: (props: React.ComponentProps<typeof FruityClassDetailTab>) => <FruityClassDetailTab {...props} params={{ ...props.params, view: "header" }} />,
    javaClassDetail: DroidClassDetailTab,
    binaryCookie: FruityBinaryCookieTab,
    keychain: FruityKeychainTab,
    keychainItem: FruityKeychainItemTab,
    uiEvents: UIEventsTab,
    uiDump: FruityUIDumpTab,
    memory: MemoryPreviewTab,
    memoryScan: MemoryRegionsTab,
    webview: FruityWebViewTab,
    jsc: FruityJSCTab,
    fridaConsole: FridaConsoleTab,
    expression: ExpressionTab,
    objcRuntime: (props: React.ComponentProps<typeof ObjCRuntimeTab>) => <ReflectionBrowser><ObjCRuntimeTab {...props} /></ReflectionBrowser>,
    swiftBrowser: (props: React.ComponentProps<typeof SwiftBrowserTab>) => <ReflectionBrowser><SwiftBrowserTab {...props} /></ReflectionBrowser>,
    swiftRuntime: SwiftRuntimeTab,
    userdefaults: FruityUserDefaultsTab,
    disassembly: DisassemblyTab,
    nsurl: FruityNSURLTab,
    flutterChannels: ({ params }: { params: { channel?: string; source?: EvidenceSource } }) => <RuntimeGate runtime="flutter"><FlutterMethodChannelsTab channel={params.channel} source={params.source} /></RuntimeGate>,
    flutterEngine: (props: React.ComponentProps<typeof FlutterTab>) => <RuntimeGate runtime="flutter"><FlutterTab {...props} /></RuntimeGate>,
    jni: JNITab,
    droidHandles: DroidHandlesTab,
    keystore: DroidKeystoreTab,
    componentMap: DroidComponentMapTab,
    droidUIEvents: DroidUIEventsTab,
    reactTraffic: ReactTrafficTab,
    droidManifest: DroidManifestTab,
    droidProviders: DroidProvidersTab,
    xpc: FruityXPCTab,
    reactNative: (props: React.ComponentProps<typeof ReactNativeTab>) => <RuntimeGate runtime="reactNative"><ReactNativeTab {...props} /></RuntimeGate>,
    reactNativeConsole: (props: React.ComponentProps<typeof ReactNativeConsoleTab>) => <RuntimeGate runtime="reactNative"><ReactNativeConsoleTab {...props} /></RuntimeGate>,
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
    memoryRegions: MemoryRegionsTab,
    binaries: BinariesTab,
    r2Search: R2SearchTab,
    typeEditor: TypeEditorTab,
    xrefGraph: XrefGraphTab,
    bookmarks: BookmarksTab,
    r2Graph: R2GraphTab,
    r2Hex: R2HexTab,
    r2Disasm: R2DisasmTab,
};
export function SessionDocument({ component, params }: { component: string; params: Record<string, unknown> }) {
  const { pid } = useSession();
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  if (component !== "traceSummary" && params.workspacePid !== undefined && pid !== undefined && params.workspacePid !== pid) {
    const tool = component.startsWith("reactNative") ? "react-native" : component === "flutterEngine" ? "flutter" : "modules";
    const label = tool === "react-native" ? "React Native" : tool === "flutter" ? "Flutter" : t("modules");
    return <div className="flex h-full flex-col items-start justify-center gap-3 p-6 text-sm">
      <p className="text-muted-foreground">{tool === "modules" ? t("workspace_process_changed") : "The process restarted. Select an instance from the current runtime."}</p>
      <Button size="sm" variant="secondary" onClick={() => openSingletonPanel({ id: tool, component: tool, title: label })}>{label}</Button>
    </div>;
  }
  const Component = views[component as keyof typeof views];
  return <ErrorBoundary><div className="flex h-full min-h-0 flex-col"><div className="min-h-0 flex-1 overflow-auto"><Component params={params as never} /></div></div></ErrorBoundary>;
}
