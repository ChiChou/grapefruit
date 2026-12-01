export interface ViewProps<P = Record<string, never>> { params: P }

export const titles: Record<string, string> = {
  dyldCache: "dyld shared cache",
  classHierarchy: "Class hierarchy",
  binaryLayout: "Binary layout",
  moduleGraph: "Module dependencies",
};

export function control(name: "hooks" | "location" | "device") {
  window.dispatchEvent(new CustomEvent("workspace:control", { detail: name }));
}

export const routes: Record<string, string> = {
  appResources: "app-resources",
  traceSummary: "traces",
  dyldCache: "modules/cache", moduleGraph: "modules/dependencies", binaryLayout: "modules/layout", classHierarchy: "classes/hierarchy", home: "home", componentMap: "components/map", timeline: "timeline",
  handles: "handles", droidHandles: "handles/android",
  infoPlist: "info-plist", entitlements: "entitlements",
  moduleImports: "modules/imports", moduleSections: "modules/sections", moduleClasses: "modules/classes", moduleRuntime: "modules/runtime", moduleSymbols: "modules/symbols", moduleExported: "modules/exports",
  classDetail: "classes/detail", protocolDetail: "protocols/detail", classDump: "classes/source", javaClassDetail: "classes/java",
  binaryCookie: "cookies", keychain: "keychain", uiDump: "ui", uiEvents: "ui/events", droidUIEvents: "ui/android", reactTraffic: "react/traffic", memory: "memory", memoryScan: "memory/scan", memoryRegions: "memory/regions", webview: "webviews", droidWebview: "webviews/android", jsc: "javascript", userdefaults: "preferences",
  disassembly: "modules/disassembly", nsurl: "network", droidHttp: "network/android", flutterChannels: "flutter", jni: "jni", keystore: "keystore", droidManifest: "manifest", droidProviders: "providers", xpc: "xpc", reactNative: "react-native", privacy: "privacy", droidResources: "resources", checksec: "mitigations", crypto: "crypto", expression: "expressions", objcRuntime: "runtime/objective-c", swiftBrowser: "runtime/swift", swiftRuntime: "swift/runtime",
  il2cppClassDetail: "il2cpp/class", il2cppClassDump: "il2cpp/source",
  binaryOverview: "binary", memoryMaps: "binary/maps", binaries: "binary/images", r2Search: "binary/search", typeEditor: "binary/types", xrefGraph: "binary/references", bookmarks: "binary/bookmarks", r2Graph: "binary/graph", r2Hex: "binary/hex", r2Disasm: "binary/disassembly",
};

export const required: Record<string, string[]> = {
  moduleGraph: ["path"], binaryLayout: ["path"],
  moduleImports: ["path"], moduleSections: ["path"], moduleClasses: ["path"], moduleRuntime: ["path"], moduleSymbols: ["path"], moduleExported: ["path"],
  classDetail: ["className"], protocolDetail: ["name"], classDump: ["className"], javaClassDetail: ["className"],
  il2cppClassDetail: ["assemblyName", "fullName"], il2cppClassDump: ["assemblyName", "fullName"],
  reactTraffic: ["handle", "arch"], uiEvents: ["id"], memory: ["address", "size"], disassembly: ["address"],
};
