import { useRef, useState } from "react";
import { NavLink, useLocation, useParams } from "react-router";
import { useTranslation } from "react-i18next";
import { ChevronDown, ChevronRight, FolderOpen } from "lucide-react";
import { useSession } from "@/context/SessionContext";
import { useRuntimes } from "@/context/RuntimeContext";
import { getRouteFeatures, getPanelFeatures, type FeatureIcon } from "@/lib/features";
import { useDock } from "@/context/DockContext";
import { destination, documents } from "@/lib/workspace";
import { useList } from "@/lib/use-list";

type Item = { id: string; label: string; icon: FeatureIcon; href?: string; open?: () => void };
const runtime = new Set(["classes", "modules", "threads", "il2cpp", "jsc", "webview", "droidWebview", "reactNative"]);
const storage = new Set(["files", "assetCatalog", "apkBrowser", "binaryCookie", "userdefaults", "keychain", "keystore", "droidResources", "droidProviders", "handles", "droidHandles"]);
const instruments = new Set(["nsurl", "droidHttp", "xpc", "crypto", "privacy", "jni", "flutterChannels", "memoryScan", "uiDump"]);

export function ActivityBar({ last }: { last: Record<string, string> }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const { device, platform, mode } = useSession();
  const { target } = useParams();
  const { pathname } = useLocation();
  const base = `/workspace/${platform}/${device}/${mode}/${encodeURIComponent(target ?? "")}`;
  const runtimes = useRuntimes();
  const host = useRef<HTMLElement>(null);
  const keys = useList(host, { selector: "[data-tool]" });
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const items: Item[] = [
    ...getRouteFeatures(platform, mode, runtimes).map((item) => ({ id: item.route, label: item.label, icon: item.icon, href: last[item.route] ?? `${base}/${item.route}` })),
    { id: "files", label: "files", icon: FolderOpen, href: `${base}/files` },
    ...getPanelFeatures(platform, mode, runtimes).filter((item) => item.component !== "files").map((item) => ({
      id: item.component, label: item.label, icon: item.icon,
      ...(documents.has(item.component) ? { open: () => openFilePanel({ id: item.id, component: item.component, title: t(item.label), params: item.params }) } : { href: destination(base, item.component, item.params) }),
    })),
  ];
  const group = (item: Item) => runtime.has(item.id) ? "nav_runtime" : storage.has(item.id) ? "nav_storage" : instruments.has(item.id) ? "nav_instrumentation" : "nav_target";
  const render = (item: Item) => {
    const content = <><item.icon aria-hidden="true" className="size-3.5 shrink-0" /><span className="truncate">{t(item.label)}</span></>;
    return item.href ? <NavLink data-tool key={item.id} to={item.href} className="tool-link" title={t(item.label)}>{content}</NavLink> : <button data-tool key={item.id} type="button" onClick={item.open} className="tool-link w-full" title={t(item.label)}>{content}</button>;
  };
  return <nav ref={host} {...keys} aria-label={t("navigation")} className="native-chrome w-[196px] shrink-0 overflow-y-auto border-r bg-sidebar/50 py-1">
    {items.filter((item) => item.id === "home").map(render)}
    {["nav_target", "nav_runtime", "nav_storage", "nav_instrumentation"].map((name) => {
      const members = items.filter((item) => item.id !== "home" && group(item) === name);
      if (!members.length) return null;
      const active = members.some((item) => item.href && (pathname === item.href || pathname.startsWith(item.href + "/")));
      const open = !collapsed.has(name);
      return <section key={name} className="mt-2">
        <button data-tool type="button" aria-expanded={open} onClick={() => setCollapsed((old) => { const next = new Set(old); if (open) next.add(name); else next.delete(name); return next; })}
          className="tree-row flex h-7 w-full items-center gap-1 px-2 text-left text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
          {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}{t(name)}{!open && active && <span className="ml-auto size-1 rounded-full bg-primary" />}
        </button>
        {open && members.map(render)}
      </section>;
    })}
  </nav>;
}
