import { formatFileSize } from "@/lib/hex";
import { ControlsTarget } from "../shared/TableControls";
import { panel as nativePanel } from "@/lib/disasm/panels";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { ArrowLeft, ArrowRight, FileCode, ExternalLink, Download } from "lucide-react";
import { useFileOpen } from "../files/FileActions";
import { useDock } from "@/context/DockContext";
import { Button } from "@/components/ui/button";
import { Platform, useSession } from "@/context/SessionContext";
import type { ModuleInfo } from "@agent/common/symbol";
import type { ViewProps } from "@/lib/workspace";
import { ModuleImportsTab, ModuleExportedTab, ModuleSectionsTab, ModuleSymbolsTab } from "./ModuleViewTabs";

import { ModuleRuntimeTab } from "./ModuleRuntimeTab";
import { ReflectionBrowser } from "../shared/ReflectionBrowser";

const sections = { symbols: ModuleSymbolsTab, imports: ModuleImportsTab, exports: ModuleExportedTab, sections: ModuleSectionsTab };
type Section = keyof typeof sections | "runtime";

const views = [
  ["moduleGraph", "Dependencies"],
  ["binaryLayout", "Binary layout"],
] as const;

function ModuleActions({ mod }: { mod: ModuleInfo }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const { platform, device, pid } = useSession();
  const { open, busy } = useFileOpen();
  const [dumping, setDumping] = useState(false);
  async function dump() {
    if (dumping) return;
    setDumping(true);
    try {
      const url = `/api/dump/${device}/${pid}?path=${encodeURIComponent(mod.path)}`;
      const response = await fetch(url, { method: "HEAD" });
      if (!response.ok) throw new Error(t("dump_decrypted_error"));
      location.assign(url);
    } catch (error) { toast.error(String(error)); }
    finally { setDumping(false); }
  }
  return <div role="toolbar" aria-label="Module actions" className="flex min-w-0 items-center gap-1 overflow-x-auto">
      <Button size="xs" variant="ghost" onClick={() => openFilePanel(nativePanel(mod, "hex", mod.base))}>Hex</Button>
      {views.map(([view, label]) => <Button size="xs" variant="ghost" key={view} onClick={() => openFilePanel({ id: `${view}:${mod.path}`, component: view, title: `${mod.name}: ${t(label)}`, params: { path: mod.path } })}>{t(label)}</Button>)}
      <span className="min-w-2 flex-1" />
      <Button size="xs" variant="ghost" disabled={busy} aria-label={t("file_open_analysis")} title={t("file_open_analysis")} onClick={() => void open(mod.name, { path: mod.path })}><FileCode />Analyze</Button>
      <Button size="icon-xs" variant="ghost" disabled={busy} aria-label={t("file_new_window")} title={t("file_new_window")} onClick={() => void open(mod.name, { path: mod.path }, true)}><ExternalLink /></Button>
      {platform !== Platform.Droid && <Button size="icon-xs" variant="ghost" disabled={dumping} aria-label={t("dump_decrypted")} title={t("dump_decrypted")} onClick={() => void dump()}><Download /></Button>}
    </div>;

}

export function ModuleRange({ mod }: { mod: ModuleInfo }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const range = `${mod.base.toLowerCase()}–0x${(BigInt(mod.base) + BigInt(mod.size)).toString(16)}`;
  return <button type="button" onClick={() => openFilePanel({ id: `memory:${mod.base}:${mod.size}`, component: "memory", title: `${mod.name}: ${mod.base}`, params: { address: mod.base, size: mod.size } })} title={`${t("modules_memory")}: ${range}`} className="block truncate font-mono text-xs text-muted-foreground hover:text-foreground hover:underline">{range}</button>;
}

export function ModulePath({ mod }: { mod: ModuleInfo }) {
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  return <button type="button" title={`${t("modules_reveal")}: ${mod.path}`} className="block max-w-full truncate text-left text-xs text-muted-foreground hover:text-foreground hover:underline" onClick={() => openSingletonPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path: mod.path.slice(0, mod.path.lastIndexOf("/")) || "/", reveal: mod.name, request: crypto.randomUUID() } })}>{mod.path}</button>;
}

export function ModuleDetailTab({ params }: ViewProps<{ mod: ModuleInfo; history?: ModuleInfo[]; cursor?: number }>) {
  const [controls, setControls] = useState<HTMLDivElement | null>(null);
  const mod = params.mod;
  const { t } = useTranslation();
  const { platform } = useSession();
  const [choices, setChoices] = useState<Record<string, Section>>({});
  const choice = choices[mod.path] ?? "symbols";
  const Component = choice === "runtime" ? null : sections[choice];
  const { api } = useDock();
  const move = (cursor: number) => {
    const next = params.history?.[cursor];
    const panel = api?.getPanel("module-preview");
    if (!next || !panel) return;
    panel.api.updateParameters({ ...params, mod: next, cursor });
    panel.api.setTitle(next.name);
  };
  return <section aria-label={`Module ${mod.name}`} className="flex h-full min-h-0 flex-col">
    <header className="shrink-0 space-y-1 border-b px-3 py-2">
      <div className="flex min-w-0 items-center gap-2">
        {params.history && <>
          <Button size="icon-xs" variant="ghost" aria-label="Previous module" title="Previous module" disabled={!params.cursor} onClick={() => move(params.cursor! - 1)}><ArrowLeft /></Button>
          <Button size="icon-xs" variant="ghost" aria-label="Next module" title="Next module" disabled={(params.cursor ?? 0) >= params.history.length - 1} onClick={() => move(params.cursor! + 1)}><ArrowRight /></Button>
        </>}
        <div className="min-w-0 flex-1"><ModulePath mod={mod} /></div>
        <div className="ml-auto flex shrink-0 items-center gap-3 text-[11px] text-muted-foreground">
          <ModuleRange mod={mod} />
          <span title={`${mod.size.toLocaleString()} B`}>{formatFileSize(mod.size)}</span>
        </div>
      </div>
      <ModuleActions key={mod.path} mod={mod} />
    </header>
    <div role="group" aria-label="Module information" className="flex min-h-10 shrink-0 items-center gap-3 overflow-x-auto border-b px-3 py-1.5">
      <div className="flex shrink-0 items-center gap-1">{(["symbols", "imports", "exports", "sections", ...(platform === Platform.Droid ? [] : ["runtime"])] as Section[]).map((value) => <Button key={value} size="xs" variant={choice === value ? "secondary" : "ghost"} aria-pressed={choice === value} onClick={() => setChoices((old) => ({ ...old, [mod.path]: value }))}>{value === "runtime" ? "Runtime types" : t(value)}</Button>)}</div>
      <div ref={setControls} className="ml-auto flex w-96 min-w-48 max-w-[50%] shrink-0 items-center" />
    </div>
    <ControlsTarget.Provider value={controls}><div className="min-h-0 flex-1" key={`${mod.path}:${choice}`}>
      {Component ? <Component params={{ path: mod.path }} /> : <ReflectionBrowser><ModuleRuntimeTab params={{ path: mod.path }} /></ReflectionBrowser>}
    </div></ControlsTarget.Provider>
  </section>;
}
