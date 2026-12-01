import type { Runtimes } from "@/context/RuntimeContext";
import type React from "react";
import {
  Anchor,
  FileText,
  FileCode,
  FolderOpen,
  FolderSearch,
  FolderKey,
  Cookie,
  Layout,
  Shield,
  Globe,
  Code,
  Settings,
  Network,
  KeyRound,
  Database,
  Cpu,
  Cable,
  Info,
  Package,
  Braces,
  Link as LinkIcon,
  Blocks,
  Puzzle,
  ShieldAlert,
  ShieldCheck,
  Layers,
  Archive,
  Lock,
  Map,
  GitBranch,
} from "lucide-react";
import { SiFlutter, SiReact, SiSwift, SiUnity } from "@icons-pack/react-simple-icons";

import type { PlatformType, ModeType } from "@/context/SessionContext";

export type FeatureIcon = React.ComponentType<{ className?: string }>;

export interface RouteFeature {
  kind: "route";
  route: string;
  icon: FeatureIcon;
  label: string;
}

export interface PanelFeature {
  kind: "panel";
  id: string;
  component: string;
  icon: FeatureIcon;
  label: string;
  desc: string;
  params?: Record<string, string>;
}

type FeatureKey = `${PlatformType}:${ModeType}`;

const rf = (route: string, icon: FeatureIcon, label: string): RouteFeature => ({
  kind: "route",
  route,
  icon,
  label,
});

const pf = (
  id: string,
  component: string,
  icon: FeatureIcon,
  label: string,
  desc: string,
  params?: Record<string, string>,
): PanelFeature => ({
  kind: "panel",
  id,
  component,
  icon,
  label,
  desc,
  params,
});

const routeFeatures: Record<FeatureKey, RouteFeature[]> = {
  "fruity:app": [
    rf("home", Info, "home"),
    rf("hooks", Anchor, "builtin_hooks"),
    rf("classes", Braces, "objc_classes"),
    rf("swift", SiSwift, "swift_classes"),
    rf("modules", Package, "loaded_modules"),
    rf("urls", LinkIcon, "URL Schemes"),
    rf("extensions", Blocks, "app_extensions"),
    rf("il2cpp", SiUnity, "il2cpp_assemblies"),
    rf("flutter", SiFlutter, "flutter_runtime"),
    rf("react-native", SiReact, "react_native_runtime"),
  ],
  "fruity:daemon": [
    rf("home", Info, "home"),
    rf("hooks", Anchor, "builtin_hooks"),
    rf("classes", Braces, "objc_classes"),
    rf("swift", SiSwift, "swift_classes"),
    rf("modules", Package, "loaded_modules"),
    rf("il2cpp", SiUnity, "il2cpp_assemblies"),
    rf("flutter", SiFlutter, "flutter_runtime"),
    rf("react-native", SiReact, "react_native_runtime"),
  ],
  "droid:app": [

    rf("home", Info, "home"),
    rf("hooks", Anchor, "builtin_hooks"),
    rf("classes", Braces, "java_classes"),
    rf("components", Puzzle, "app_components"),
    rf("modules", Package, "loaded_modules"),
    rf("urls", LinkIcon, "URL Schemes"),
    rf("il2cpp", SiUnity, "il2cpp_assemblies"),
    rf("flutter", SiFlutter, "flutter_runtime"),
    rf("react-native", SiReact, "react_native_runtime"),
  ],
  "droid:daemon": [
    rf("home", Info, "home"),
    rf("hooks", Anchor, "builtin_hooks"),
    rf("classes", Braces, "java_classes"),
    rf("modules", Package, "loaded_modules"),
    rf("il2cpp", SiUnity, "il2cpp_assemblies"),
    rf("flutter", SiFlutter, "flutter_runtime"),
    rf("react-native", SiReact, "react_native_runtime"),
  ],
};

const panelFeatures: Record<FeatureKey, PanelFeature[]> = {
  "fruity:app": [
    pf("app_resources_tab", "appResources", Archive, "App Resources", "Discover intents, privacy manifests, snapshots, and bundle resources"),
    pf("objc-runtime", "objcRuntime", Braces, "Objective-C", "Browse classes, protocols, and runtime relationships"),
    pf("swift-browser", "swiftBrowser", SiSwift, "Swift", "Browse Swift types and reflection metadata"),
    pf("dyld_cache_tab", "dyldCache", Layers, "dyld Shared Cache", "Cache mappings and loaded image ranges"),
    pf("checksec_tab", "checksec", ShieldCheck, "mitigations", "home_checksec_desc"),
    pf("files_tab", "files", FolderSearch, "files", "home_files_desc", {
      path: "~",
    }),
    pf(
      "asset_catalog_tab",
      "assetCatalog",
      Layers,
      "Assets.car",
      "home_assetcatalog_desc",
    ),
    pf("handles_tab", "handles", FolderOpen, "lsof", "home_lsof_desc"),
    pf(
      "info_plist_tab",
      "infoPlist",
      FileText,
      "Info.plist",
      "home_infoplist_desc",
    ),
    pf(
      "binary_cookie_tab",
      "binaryCookie",
      Cookie,
      "Binary Cookies",
      "home_cookies_desc",
    ),
    pf(
      "userdefaults_tab",
      "userdefaults",
      Settings,
      "UserDefaults",
      "home_userdefaults_desc",
    ),
    pf(
      "entitlements_tab",
      "entitlements",
      Shield,
      "Entitlements",
      "home_entitlements_desc",
    ),
    pf("keychain_tab", "keychain", FolderKey, "KeyChain", "home_keychain_desc"),
    pf("ui_dump_tab", "uiDump", Layout, "inspect_ui", "home_ui_desc"),
    pf("webview_tab", "webview", Globe, "WebViews", "home_webview_desc"),
    pf("jsc_tab", "jsc", Code, "JSContext", "home_jsc_desc"),
    pf("nsurl_tab", "nsurl", Network, "NSURL", "home_nsurl_desc"),
    pf("xpc_tab", "xpc", Cable, "XPC", "home_xpc_desc"),
    pf(
      "privacy_tab",
      "privacy",
      ShieldAlert,
      "privacy_monitor",
      "home_privacy_desc",
    ),
    pf("crypto_tab", "crypto", Lock, "crypto_monitor", "home_crypto_desc"),
    pf("expression_tab", "expression", GitBranch, "expression_lab", "home_expression_desc"),
  ],
  "fruity:daemon": [
    pf("objc-runtime", "objcRuntime", Braces, "Objective-C", "Browse classes, protocols, and runtime relationships"),
    pf("swift-browser", "swiftBrowser", SiSwift, "Swift", "Browse Swift types and reflection metadata"),
    pf("dyld_cache_tab", "dyldCache", Layers, "dyld Shared Cache", "Cache mappings and loaded image ranges"),
    pf("checksec_tab", "checksec", ShieldCheck, "mitigations", "home_checksec_desc"),
    pf("files_tab", "files", FolderSearch, "files", "home_files_desc", {
      path: "/",
    }),
    pf("handles_tab", "handles", FolderOpen, "lsof", "home_lsof_desc"),
    pf("nsurl_tab", "nsurl", Network, "NSURL", "home_nsurl_desc"),
    pf("xpc_tab", "xpc", Cable, "XPC", "home_xpc_desc"),
    pf(
      "privacy_tab",
      "privacy",
      ShieldAlert,
      "privacy_monitor",
      "home_privacy_desc",
    ),
    pf("expression_tab", "expression", GitBranch, "expression_lab", "home_expression_desc"),
  ],
  "droid:app": [
    pf("component_map", "componentMap", Network, "Component Map", ""),
    pf("droid_ui_events", "droidUIEvents", Layout, "UI Events", ""),
    pf("checksec_tab", "checksec", ShieldCheck, "mitigations", "home_checksec_desc"),
    pf("apk_browser_tab", "apkBrowser", Package, "apk_browser", "home_apk_browser_desc"),
    pf("files_tab", "files", FolderSearch, "files", "home_files_desc", {
      path: "/",
    }),
    pf(
      "droid_handles_tab",
      "droidHandles",
      FolderOpen,
      "lsof",
      "home_lsof_desc",
    ),
    pf(
      "droid_manifest_tab",
      "droidManifest",
      FileCode,
      "AndroidManifest.xml",
      "home_manifest_desc",
    ),
    pf("keystore_tab", "keystore", KeyRound, "keystore", "home_keystore_desc"),
    pf(
      "droid_providers_tab",
      "droidProviders",
      Database,
      "content_providers",
      "home_providers_desc",
    ),
    pf("jni_trace_tab", "jni", Cpu, "jni_trace", "home_jni_desc"),
    pf(
      "privacy_tab",
      "privacy",
      ShieldAlert,
      "privacy_monitor",
      "home_privacy_desc",
    ),
    pf(
      "droid_webview_tab",
      "droidWebview",
      Globe,
      "WebViews",
      "home_webview_desc",
    ),
    pf("crypto_tab", "crypto", Lock, "crypto_monitor", "home_crypto_desc"),
    pf("droid_http_tab", "droidHttp", Network, "HTTP", "home_http_desc"),
    pf(
      "droid_resources_tab",
      "droidResources",
      Archive,
      "Resources",
      "Browse Android app resources",
    ),
  ],
  "droid:daemon": [
    pf("checksec_tab", "checksec", ShieldCheck, "mitigations", "home_checksec_desc"),
    pf("files_tab", "files", FolderSearch, "files", "home_files_desc", {
      path: "/",
    }),
    pf(
      "droid_handles_tab",
      "droidHandles",
      FolderOpen,
      "lsof",
      "home_lsof_desc",
    ),
    pf("jni_trace_tab", "jni", Cpu, "jni_trace", "home_jni_desc"),
  ],
};

export function getRouteFeatures(
  platform: PlatformType | undefined,
  mode: ModeType | undefined,
  runtimes?: Runtimes,
): RouteFeature[] {
  if (!platform || !mode) return [];
  return (routeFeatures[`${platform}:${mode}`] ?? []).filter((feature) => feature.route === "il2cpp" ? runtimes?.il2cpp : feature.route === "flutter" ? runtimes?.flutter : feature.route === "react-native" ? runtimes?.reactNative : true);
}

export function getPanelFeatures(
  platform: PlatformType | undefined,
  mode: ModeType | undefined,
  _runtimes?: Runtimes,
): PanelFeature[] {
  if (!platform || !mode) return [];
  return [...(panelFeatures[`${platform}:${mode}`] ?? []), pf("memory_regions_tab", "memoryRegions", Map, "Memory Map", "")];
}
