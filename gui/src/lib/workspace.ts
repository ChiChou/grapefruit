export interface ViewProps<P = Record<string, never>> { params: P }

export function control(name: "hooks" | "location" | "threads") {
  window.dispatchEvent(new CustomEvent("workspace:control", { detail: name }));
}

export const documents = new Set(["file", "files", "apkBrowser", "imagePreview", "audioPreview", "hexPreview", "textEditor", "plistPreview", "sqliteEditor", "fontPreview", "hermesFile", "hermesAnalysis", "dexViewer", "assetCatalog", "xcprivacy"]);

export const routes: Record<string, string> = {
  home: "home",
  handles: "handles", droidHandles: "handles/android",
  infoPlist: "info-plist", entitlements: "entitlements",
  moduleImports: "modules/imports", moduleSections: "modules/sections", moduleClasses: "modules/classes", moduleSymbols: "modules/symbols", moduleExported: "modules/exports",
  classDetail: "classes/detail", classDump: "classes/source", javaClassDetail: "classes/java",
  binaryCookie: "cookies", keychain: "keychain", uiDump: "ui", memory: "memory", memoryScan: "memory/scan", webview: "webviews", droidWebview: "webviews/android", jsc: "javascript", userdefaults: "preferences",
  disassembly: "modules/disassembly", nsurl: "network", droidHttp: "network/android", flutterChannels: "flutter", jni: "jni", keystore: "keystore", droidManifest: "manifest", droidProviders: "providers", xpc: "xpc", reactNative: "react-native", privacy: "privacy", droidResources: "resources", checksec: "mitigations", crypto: "crypto",
  il2cppClassDetail: "il2cpp/class", il2cppClassDump: "il2cpp/source",
  binaryOverview: "binary", memoryMaps: "binary/maps", binaries: "binary/images", r2Search: "binary/search", typeEditor: "binary/types", xrefGraph: "binary/references", bookmarks: "binary/bookmarks", r2Graph: "binary/graph", r2Hex: "binary/hex", r2Disasm: "binary/disassembly",
};

export const required: Record<string, string[]> = {
  moduleImports: ["path"], moduleSections: ["path"], moduleClasses: ["path"], moduleSymbols: ["path"], moduleExported: ["path"],
  classDetail: ["className"], classDump: ["className"], javaClassDetail: ["className"],
  il2cppClassDetail: ["assemblyName", "fullName"], il2cppClassDump: ["assemblyName", "fullName"],
  memory: ["address", "size"], disassembly: ["address"],
};

export function destination(base: string, component: string, params?: Record<string, unknown>) {
  const route = documents.has(component) ? "files" : routes[component];
  if (!route) return `${base}/home`;
  const query = new URLSearchParams();
  if (!documents.has(component)) for (const [key, value] of Object.entries(params ?? {})) {
    if (value !== undefined && value !== null) query.set(key, String(value));
  }
  return `${base}/${route}${query.size ? `?${query}` : ""}`;
}
