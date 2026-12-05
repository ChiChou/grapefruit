import { canLeave } from "@/lib/close-document";
import { Menubar } from "@base-ui/react/menubar";
import { follow } from "@/lib/analysis/follow";
import { useArtifactPanel, type ArtifactPanel } from "../layout/ArtifactPanels";
import { Checksec } from "./Checksec";
import { Strings } from "./Strings";
import { PackageTree } from "./PackageTree";
import { CommandTree } from "./CommandTree";
import type { Patch } from "@/lib/hex-edit";
import { ArchivePreview } from "./ArchivePreview";
import { ArchiveTree } from "./ArchiveTree";
import { LiveMinimap, type MinimapState } from "../shared/LiveMinimap";
import { MemoryMap } from "./MemoryMap";
import { NativeLinear } from "./NativeLinear";
import { Metadata } from "./Metadata";
import { DisassemblyMinimap } from "../shared/DisassemblyMinimap";
import { RenameDialog } from "../shared/RenameDialog";
import { HermesDisasm } from "../shared/HermesDisasm";
import { createPortal } from "react-dom";
import { AnalysisTabs } from "./AnalysisTabs";
import { BinaryTable } from "./BinaryTable";
import { BinaryDisassembly } from "./BinaryDisassembly";
import { RuntimeEvidence } from "./RuntimeEvidence";
import { findings, type Finding } from "@/lib/analysis/findings";
import { Code } from "../shared/Code";
import { plain } from "@/lib/syntax/highlight";
import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Plus, ArrowLeft, ArrowRight, Braces, Shapes, Map, Layers, Hash, Library, Terminal, Database, Boxes, Info as InfoIcon, Binary, Pencil, Copy, Save, Download, Ellipsis, ExternalLink, List, Loader2, Search, X } from "lucide-react";
import { toast } from "sonner";
import type { IDockviewPanelProps } from "dockview";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger, TooltipProvider } from "@/components/ui/tooltip";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem, DropdownMenuCheckboxItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger } from "@/components/ui/dropdown-menu";
import { ResizablePanel, ResizablePanelGroup, ResizableHandle } from "@/components/ui/resizable";
import { CFGView } from "@/components/shared/CFGView";
import { useTitle } from "../layout/Shell";
import * as store from "@/lib/analysis/store";
import { open } from "@/lib/analysis/adapters";
import { bookmark, initial, visit, reuse, address, same, documents, dismiss, key } from "@/lib/analysis/model";
import type { Analysis, File, Item, Kind, Location, Mode, Section, State } from "@/lib/analysis/types";
import { formatSize } from "@/lib/explorer";
import { useChanges, download } from "./data";
import { Bytes, Listing } from "./Listing";

const tableSections = ["sections", "strings", "imports", "exports", "findings"] as const satisfies readonly Section[];
const catalogIcons = { symbols: Hash, libraries: Library, commands: Terminal, pool: Database, modules: Boxes, types: Shapes, segments: Layers } as const;
const isTableSection = (section: Section): section is typeof tableSections[number] => (tableSections as readonly Section[]).includes(section);

export function FilePage() {
  const { id = "" } = useParams();
  return <FileWorkspace key={id} id={id} />;
}

export function FileTab({ params, api }: IDockviewPanelProps<{ id: string }>) {
  return <FileWorkspace key={params.id} id={params.id} host={api} embedded />;
}

function Loading() {
  return <div role="status" aria-label="Analyzing" className="flex h-full items-center justify-center gap-2 text-xs text-muted-foreground"><Loader2 className="size-4 animate-spin" /><span>Analyzing</span></div>;
}

export function FileWorkspace({ id, embedded = false, host }: { id: string; host?: IDockviewPanelProps["api"]; embedded?: boolean }) {
  const { t } = useTranslation();
  const file = useQuery({ queryKey: ["file", id], queryFn: () => store.file(id), staleTime: Infinity });
  const state = useQuery({ queryKey: ["file-state", id], queryFn: () => store.state(id), staleTime: Infinity });
  useChanges();
  const panel = useArtifactPanel(file.data, host);
  if (file.error || state.error) return <p role="alert" className="p-4 text-sm text-destructive">{file.error?.message || state.error?.message}</p>;
  if (file.isLoading || state.isLoading) return <Loading />;
  if (!file.data) return <div className="p-4 text-sm"><p>{t("file_missing")}</p><Link className="text-primary" target={embedded ? "_blank" : undefined} rel="noopener" to="/files">{t("file_workspaces")}</Link></div>;
  const content = <Content file={file.data} state={state.data ?? initial()} embedded={embedded} panel={panel} onClose={() => host?.close()} />;
  return panel ? <><span hidden data-file-owner={id} />{createPortal(content, panel.stage)}</> : content;
}

function Content({ file, state, embedded, onClose, panel }: { onClose(): void; panel?: ArtifactPanel; file: File; state: State; embedded: boolean }) {
  const [input, setInput] = useState(file);
  useEffect(() => { setInput((old) => old.id === file.id && old.revision === file.revision ? old : file); }, [file]);
  const current = useRef(state);
  useEffect(() => { current.current = state; }, [state]);
  const { t } = useTranslation();
  const client = useQueryClient();
  const [actionsHost, setActionsHost] = useState<HTMLElement | null>(null);
  useEffect(() => { if (!embedded) setActionsHost(document.getElementById("binary-actions")); }, [embedded]);
  const [historyHost, setHistoryHost] = useState<HTMLElement | null>(null);
  useEffect(() => { if (!embedded) setHistoryHost(document.getElementById("binary-history")); }, [embedded]);
  const [status, setStatus] = useState<HTMLElement | null>(null);
  useEffect(() => { if (!embedded) setStatus(document.getElementById("workspace-status")); }, [embedded]);
  const [pane, setPaneState] = useState<"catalog" | "map" | "overview" | null>(state.pane === undefined ? "catalog" : state.pane);
  const setPane = (pane: "catalog" | "map" | "overview" | null) => { setPaneState(pane); update({ ...current.current, pane }); };
  const [selection, setSelection] = useState<Item>();
  const [raw, setAnalysis] = useState<Analysis>();
  const analysis = useMemo<Analysis | undefined>(() => raw ? { ...raw, lists: { ...Object.fromEntries(Object.entries(raw.lists).map(([section, items]) => [section, items?.map((item) => state.names?.[item.id] && section === "functions" ? { ...item, name: state.names[item.id] } : item)])), ...(raw.lists.strings ? { findings: findings(raw.lists.strings) } : {}) } } : undefined, [raw, state.names]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);
  const [searches, setSearches] = useState<Record<string, string>>({});
  const [go, setGo] = useState("");
  const [goOpen, setGoOpen] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [mapState, setMapState] = useState<MinimapState>();
  const [minimapViewport, setMinimapViewport] = useState<{ start: number; end: number }>();
  const kind = state.kind ?? file.kind;
  const commitBytes = kind === "archive" ? undefined : (patches: Patch[]) => store.patch(file.id, file.data.byteLength, patches);
  const codeOptions = { ...state, bytes: state.bytes ?? !embedded };
  const location = state.history[state.cursor] ?? { section: "overview" };
  const contextual = kind === "native" || kind === "hex";
  const sections = Object.keys(analysis?.lists ?? {}) as Section[];
  const catalogs: Section[] = sections.filter((entry) => entry !== "relocations" && entry !== "segments" && !isTableSection(entry));
  const selected = state.section ?? location.section;
  const section = catalogs.includes(selected) ? selected : catalogs[0] ?? "functions";
  const search = searches[section] ?? "";
  const setSearch = (value: string) => setSearches((previous) => ({ ...previous, [section]: value }));
  const title = embedded ? undefined : file.name;
  useTitle(title);
  useEffect(() => {
    const controller = new AbortController();
    setAnalysis(undefined);
    setError("");
    setLoading(true);
    void store.state(input.id).then(async (saved) => {
      const value = await open(input, kind, controller.signal, saved.names);
      const next = value.hydrate ? { ...value, lists: { ...value.lists, ...await value.hydrate() } } : value;
      if (controller.signal.aborted) return;
      const functions = [...(next.lists.functions ?? []), ...(next.lists.types ?? []).flatMap((type) => type.members ?? [])];
      const location = saved.history[saved.cursor];
      const selected = location?.section === "functions" ? functions.find((item) => item.id === location.item) : undefined;
      const item = selected ?? functions[0];
      if (item && !next.linear && !next.bytecode) await Promise.allSettled([
        client.ensureQueryData({ queryKey: ["file-code", input.id, "linear", item.id, !!saved.bytes], queryFn: () => next.disassemble(item, { bytes: !!saved.bytes }), staleTime: Infinity }),
        ...(item.address === undefined || !next.references ? [] : [client.ensureQueryData({ queryKey: ["file-address-refs", input.id, item.id], queryFn: () => next.references!(item, "functions"), staleTime: Infinity })]),
      ]);
      if (!controller.signal.aborted) setAnalysis(next);
    }).catch((error: unknown) => { if (!controller.signal.aborted) setError(String(error)); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [input, kind, attempt, client]);
  const update = (next: State) => {
    if (panel) next = follow(next);
    current.current = next;
    client.setQueryData(["file-state", file.id], next);
    setSaving(true);
    void store.saveState(file.id, next)
      .catch((error) => toast.error(String(error))).finally(() => setSaving(false));
  };
  const offsetAt = (value: number) => {
    const region = [...(analysis?.image?.sections ?? []), ...(analysis?.image?.segments ?? [])].find((s) => value >= Number(s.address) && value - Number(s.address) < s.file_size);
    return region ? region.offset + value - Number(region.address) : undefined;
  };
  const addressAt = (offset: number) => {
    const region = [...(analysis?.image?.sections ?? []), ...(analysis?.image?.segments ?? [])].find((s) => offset >= s.offset && offset - s.offset < s.file_size);
    return region ? Number(region.address) + offset - region.offset : undefined;
  };
  const viewable = (next: Location) => {
    if (kind === "hex") return next.section === "bytes" || next.section === "overview";
    if (analysis?.restricted && ["functions", "strings", "findings", "xrefs"].includes(next.section)) return false;
    if (analysis?.image && next.section === "sections") return false;
    if (!next.item || ["functions", "bytes", "contents", "commands", "strings", "findings"].includes(next.section)) return true;
    const item = itemAt(next);
    return !!(item?.classInfo || item?.properties || item?.members?.length || item?.links?.length);
  };
  const route = (next: Location) => {
    if (next.item && ["symbols", "imports", "exports"].includes(next.section) && analysis?.image) {
      if (analysis.restricted) return;
      const item = itemAt(next);
      if (item?.address === undefined || item.address === 0 || !Number.isSafeInteger(item.address)) return;
      const region = analysis.image.sections.find((region) => region.file_size > 0 && item.address! >= Number(region.address) && item.address! - Number(region.address) < region.file_size && (analysis.image!.info.format !== "ELF" || !!((region.flags ?? 0) & 2)));
      if (!region) return;
      return region.permissions.includes("x") ? { section: "functions" as const, item: address(item.address), mode: "disassembly" as const } : { section: "bytes" as const, item: address(region.offset + item.address - Number(region.address)) };
    }
    if (next.item && (next.section === "sections" || next.section === "segments")) {
      const regions = analysis?.image?.[next.section];
      const region = regions?.[Number(next.item.split(":").at(-1))];
      return region?.file_size ? { section: "bytes" as const, item: address(region.offset) } : undefined;
    }
    return viewable(next) ? next : undefined;
  };
  const move = (next: Location, replace: boolean) => {
    if (analysis?.image && next.section === "sections" && next.item === undefined) { setPane("map"); return; }
    setSelection(undefined);
    const target = route(next);
    if (!target) return;
    const offset = target.section === "bytes" ? Number(target.item ?? current.current.offset ?? 0)
      : target.section === "functions" ? offsetAt(itemAt(target)?.address ?? Number(target.item)) : undefined;
    update({ ...(replace ? reuse : visit)(current.current, target), section: current.current.section ?? section, ...(offset !== undefined && Number.isSafeInteger(offset) ? { offset } : {}) });
  };
  const history = (delta: number) => {
    setSelection(undefined);
    const cursor = current.current.cursor + delta;
    const target = current.current.history[cursor];
    if (!target) return;
    const offset = target.section === "bytes" ? Number(target.item ?? 0) : target.section === "functions" ? offsetAt(itemAt(target)?.address ?? Number(target.item)) : undefined;
    update({ ...current.current, cursor, section: current.current.section ?? section, ...(offset !== undefined ? { offset } : {}) });
  };
  const navigate = (next: Location) => move(next, false);
  const preview = (next: Location) => move(next, true);
  const allFunctions = useMemo(() => [...(analysis?.lists.functions ?? []), ...(analysis?.lists.types ?? []).flatMap((type) => type.members ?? [])], [analysis]);
  const deferredSearch = useDeferredValue(search.toLowerCase());
  const items = useMemo(() => (analysis?.lists[section] ?? []).filter((item) => `${item.name} ${item.detail ?? ""} #${item.id} ${item.address === undefined ? "" : address(item.address)}`.toLowerCase().includes(deferredSearch)), [analysis, section, deferredSearch]);
  const itemAt = (entry: Location) => analysis?.lists[entry.section]?.find((item) => item.id === entry.item)
    ?? (entry.section === "functions" ? allFunctions.find((item) => item.id === entry.item)
      ?? (/^0x[\da-f]+$/i.test(entry.item ?? "") ? { id: entry.item!, name: allFunctions.find((fn) => fn.address !== undefined && fn.size !== undefined && Number(entry.item) >= fn.address && Number(entry.item) < fn.address + fn.size)?.name ?? entry.item!, address: Number(entry.item) } : undefined) : undefined);
  const savedTabs = documents(panel ? follow(state) : state).filter((tab) => viewable(tab));
  const originalDisassembly = savedTabs.find((tab) => key(tab) === "functions:disassembly") ?? (allFunctions[0] ? { section: "functions" as const, item: allFunctions[0].id, mode: "disassembly" as const } : undefined);
  const syncedAddress = analysis?.linear && state.offset !== undefined ? addressAt(state.offset) : undefined;
  const disassembly = originalDisassembly && syncedAddress !== undefined ? { ...originalDisassembly, item: address(syncedAddress - syncedAddress % 4) } : originalDisassembly;
  const hexOffset = state.offset ?? (disassembly ? offsetAt(itemAt(disassembly)?.address ?? 0) : undefined) ?? 0;
  const disassemblyAddress = disassembly ? itemAt(disassembly)?.address : undefined;
  const tabs = kind === "hex" ? [{ section: "bytes" as const, item: address(state.offset ?? 0) }] : kind === "archive" ? savedTabs.filter((tab) => tab.section !== "overview") : disassembly ? [disassembly, ...(analysis?.linear ? [{ section: "bytes" as const, item: address(hexOffset) }] : []), ...savedTabs.filter((tab) => key(tab) !== "functions:disassembly" && (!analysis?.linear || tab.section !== "bytes"))] : [{ section: "overview" as const }, ...savedTabs];
  const active = location.section === "overview" && !location.item && disassembly ? disassembly : tabs.find((tab) => key(tab) === key(location)) ?? tabs[0];
  const modeAt = (tab: Location): Mode => tab.mode ?? "disassembly";
  const switchMode = (tab: Location, mode: Mode) => navigate({ ...tab, mode });
  const currentAddress = active?.section === "functions" ? itemAt(active)?.address : active?.section === "bytes" ? addressAt(hexOffset) : undefined;
  const cursorItem = active?.section === "bytes" && currentAddress !== undefined ? { id: address(currentAddress), name: address(currentAddress), address: currentAddress } : active?.item ? itemAt(active) : undefined;
  const selectedFunction = currentAddress === undefined ? undefined : [...allFunctions].sort((a, b) => (a.address ?? Number.MAX_SAFE_INTEGER) - (b.address ?? Number.MAX_SAFE_INTEGER)).filter((item) => (item.address ?? Number.MAX_SAFE_INTEGER) <= currentAddress).at(-1)?.id;
  const tableViews = [
    { section: "sections", label: "Sections" },
    { section: "strings", label: "Strings" },
    { section: "imports", label: "Imports" },
    { section: "exports", label: "Exports" },
    { section: "findings", label: "Findings" },
  ].filter((view) => !(analysis?.image && view.section === "sections")).filter((view) => (view.section === "strings" && analysis?.strings) || analysis?.lists[view.section as Section]?.length) as { section: typeof tableSections[number]; label: string }[];

  const historyControls = <>
      <Button variant="ghost" size="icon-sm" aria-label={t("file_back")} title={t("file_back")} disabled={state.cursor <= 0} onClick={() => history(-1)}><ArrowLeft className="h-4 w-4" /></Button>
      <Button variant="ghost" size="icon-sm" aria-label={t("file_forward")} title={t("file_forward")} disabled={state.cursor >= state.history.length - 1} onClick={() => history(1)}><ArrowRight className="h-4 w-4" /></Button>
  </>;
  const bookmarkAction = <DropdownMenuItem disabled={saving} onClick={() => update(bookmark(current.current, location))}>{state.bookmarks.some((entry) => same(entry, location)) ? "Remove Bookmark" : "Add Bookmark"}</DropdownMenuItem>;
  const bookmarkItems = state.bookmarks.map((entry, i) => <DropdownMenuItem key={i} onClick={() => navigate(entry)}>{analysis?.lists[entry.section]?.find((item) => item.id === entry.item)?.name ?? entry.item ?? t(`file_section_${entry.section}`)}</DropdownMenuItem>);
  const bookmarksMenu = <>{bookmarkAction}<DropdownMenuSub><DropdownMenuSubTrigger disabled={!state.bookmarks.length}>{t("file_bookmarks")}</DropdownMenuSubTrigger><DropdownMenuSubContent>{bookmarkItems}</DropdownMenuSubContent></DropdownMenuSub></>;
  const menuTrigger = "h-full px-2 text-xs outline-none hover:bg-accent focus-visible:bg-accent data-popup-open:bg-accent";
  const fileMenu = <DropdownMenu><DropdownMenuTrigger render={panel ? <button className={menuTrigger} /> : <Button size="icon-sm" variant="ghost" aria-label="More analysis actions" title="More analysis actions" />}>{panel ? "File" : <Ellipsis className="size-4" />}</DropdownMenuTrigger><DropdownMenuContent align={panel ? "start" : "end"} className="w-56">
          {!panel && bookmarksMenu}
          {!panel && <DropdownMenuSub><DropdownMenuSubTrigger>Open as <span className="ml-auto mr-1 text-xs text-muted-foreground">{t(`file_kind_${kind}`)}</span></DropdownMenuSubTrigger><DropdownMenuSubContent>{(["native", "hermes", "flutter", "archive", "hex"] as Kind[]).map((value) => <DropdownMenuItem key={value} onClick={() => update({ ...initial(), kind: value })}>{t(`file_kind_${value}`)}</DropdownMenuItem>)}</DropdownMenuSubContent></DropdownMenuSub>}
          {!panel && <DropdownMenuSeparator />}
          {file.saved === false && <DropdownMenuItem onClick={() => void store.keep(file.id).then(() => toast.success("Saved to Binaries")).catch((error) => toast.error(String(error)))}><Save className="size-4" />Save to Binaries</DropdownMenuItem>}
          <DropdownMenuItem onClick={() => download(file.data, file.name)}><Download className="size-4" />{t("download")}</DropdownMenuItem>
          {analysis?.export && <DropdownMenuSub><DropdownMenuSubTrigger>Export</DropdownMenuSubTrigger><DropdownMenuSubContent>
            <DropdownMenuItem disabled={exporting} onClick={() => void exportFile("disassembly")}>Disassembly (.asm)</DropdownMenuItem>
            <DropdownMenuItem disabled={exporting} onClick={() => void exportFile("decompiled")}>JavaScript (.js)</DropdownMenuItem>
          </DropdownMenuSubContent></DropdownMenuSub>}
          {embedded && <><DropdownMenuSeparator /><DropdownMenuItem onClick={() => {
            if (!canLeave(document.querySelector(`[data-file-id="${CSS.escape(file.id)}"]`))) return;
            const popup = window.open("about:blank", "_blank");
            if (!popup) { toast.error("Window blocked"); return; }
            popup.opener = null;
            void store.copy(file.id).then((next) => { popup.location.replace(`/files/${next.id}`); onClose(); }).catch((error) => { popup.close(); toast.error(String(error)); });
          }}><ExternalLink className="size-4" />{t("file_new_window")}</DropdownMenuItem></>}
        </DropdownMenuContent></DropdownMenu>;
  const fileControls = <div role="group" aria-label="Analysis views" className={`flex shrink-0 items-center gap-1 ${embedded && !panel ? "ml-2 border-l pl-2" : "ml-auto"}`}>
        {panel ? <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-sm" variant="ghost" aria-label="Open view" title="Open view" />}><Plus className="size-4" /></DropdownMenuTrigger><DropdownMenuContent align="end">
          {(kind === "archive" || !!analysis?.image) && <DropdownMenuItem onClick={() => navigate({ section: "checksec" })}>Checksec</DropdownMenuItem>}
          {!analysis?.linear && <DropdownMenuItem onClick={() => navigate({ section: "bytes" })}>Hex</DropdownMenuItem>}
          {tableViews.map((view) => <DropdownMenuItem key={view.section} onClick={() => navigate({ section: view.section })}>{view.label}</DropdownMenuItem>)}
        </DropdownMenuContent></DropdownMenu> : <>
        {(kind === "archive" || !!analysis?.image) && <Button size="sm" variant="ghost" onClick={() => navigate({ section: "checksec" })}>Checksec</Button>}
        {!analysis?.linear && <Button size="icon-sm" variant="ghost" title="Open Hex" aria-label="Open Hex" aria-pressed={location.section === "bytes"} onClick={() => navigate({ section: "bytes" })}><Binary className="size-4" /></Button>}
        {(embedded ? tableViews : tableViews.filter((view) => view.section === "strings")).map((view) => <Button key={view.section} size="sm" variant={location.section === view.section && location.item === undefined ? "secondary" : "ghost"} title={`${view.label} · ${analysis?.lists[view.section]?.length.toLocaleString()}`} aria-label={view.label} aria-pressed={location.section === view.section && location.item === undefined} onClick={() => navigate({ section: view.section })}>{view.label}</Button>)}
        </>}
        {!panel && fileMenu}
      </div>;
  const controls = <header role="toolbar" aria-label={embedded ? "Analysis navigation" : "Analysis controls"} className="flex h-full min-w-0 flex-nowrap items-center gap-1 overflow-hidden px-1">
      {embedded && historyControls}
      {active?.section !== "functions" ? null : goOpen ? <Input autoFocus onFocus={(event) => event.target.select()} className="mx-1 h-7 min-w-24 max-w-xl flex-1 font-mono text-xs" aria-label={t("file_go")} placeholder={t("file_go")} value={go} onChange={(e) => setGo(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") jump(); else if (e.key === "Escape") setGoOpen(false); }} onBlur={() => setGoOpen(false)} /> : !embedded ? <button type="button" aria-label="Go to address" title="Go to address · G" onClick={() => { setGo(currentAddress === undefined ? "" : address(currentAddress)); setGoOpen(true); }} className="mx-2 flex min-w-0 max-w-48 flex-1 items-center gap-3 text-left text-xs"><span className="shrink-0 font-mono text-primary">{currentAddress === undefined ? "Go to address…" : address(currentAddress)}</span><span className="truncate text-muted-foreground @max-[1100px]:hidden">{cursorItem?.name}</span></button> : null}
      {embedded && fileControls}
    </header>;

  async function rename(item: Item, name: string) {
    try {
      await analysis?.rename?.(item, name);
      update({ ...state, names: { ...state.names, [item.id]: name } });
      await Promise.all([client.invalidateQueries({ queryKey: ["file-code", file.id] }), client.invalidateQueries({ queryKey: ["file-graph", file.id] })]);
    } catch (error) { toast.error(String(error)); }
  }
  async function exportFile(mode: "disassembly" | "decompiled") {
    if (!analysis?.export || exporting) return;
    setExporting(true);
    try { download(await analysis.export(mode), `${file.name.replace(/\.[^.]+$/, "")}.${mode === "disassembly" ? "asm" : "js"}`); }
    catch (error) { toast.error(String(error)); }
    finally { setExporting(false); }
  }
  function jump() {
    const query = go.trim().toLowerCase();
    const fn = allFunctions.find((item) => item.name.toLowerCase() === query || item.id.toLowerCase() === query || (item.address !== undefined && address(item.address) === query))
      ?? allFunctions.find((item) => item.name.toLowerCase().includes(query));
    if (fn && query) { navigate({ section: "functions", item: fn.id }); setGoOpen(false); }
    else if (/^0x[\da-f]+$/i.test(query) && kind !== "hermes" && kind !== "archive") { navigate({ section: "functions", item: query }); setGoOpen(false); }
    else toast.error(t("no_results"));
  }
  useEffect(() => {
    const openGo = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target?.closest("input, textarea, [contenteditable=true]") || event.altKey || event.shiftKey) return;
      if (active?.section === "functions" && ((!event.ctrlKey && !event.metaKey && event.key.toLowerCase() === "g") || ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "l"))) {
        event.preventDefault();
        setGoOpen(true);
      }
    };
    window.addEventListener("keydown", openGo);
    return () => window.removeEventListener("keydown", openGo);
  }, [active?.section]);
  if (loading) return <Loading />;
  const categories = contextual && <TooltipProvider><div role="toolbar" aria-label="Navigation category" aria-orientation={embedded ? "horizontal" : "vertical"} className={embedded ? "flex h-9 shrink-0 items-center gap-1 overflow-x-auto border-b bg-sidebar/50 px-2" : "flex w-14 shrink-0 flex-col items-center gap-1 overflow-y-auto border-r bg-sidebar/50 py-2"}>
          {[...catalogs.map((entry) => ({ value: entry, label: analysis?.bytecode && entry === "types" ? "Class tree" : analysis?.bytecode && entry === "functions" ? "Methods" : t(`file_section_${entry}`), icon: entry === "functions" ? Braces : catalogIcons[entry as keyof typeof catalogIcons] ?? Layers })), ...(analysis?.image ? [{ value: "map", label: "Memory map", icon: Map }] : []), { value: "overview", label: "Overview", icon: InfoIcon }].map(({ value, label, icon: Icon }) => {
            const active = value === (pane === "map" || pane === "overview" ? pane : section);
            return <Tooltip key={value}><TooltipTrigger render={<button type="button" aria-label={label} aria-pressed={active} className={`${buttonVariants({ size: "icon-sm", variant: active ? "secondary" : "ghost" })} ${embedded ? "" : "relative size-11 shrink-0 aria-pressed:bg-primary/15 aria-pressed:after:absolute aria-pressed:after:inset-y-2 aria-pressed:after:left-0 aria-pressed:after:w-0.5 aria-pressed:after:rounded-full aria-pressed:after:bg-primary"} ${active ? "text-primary" : "text-muted-foreground"}`} onClick={() => {
              const pane = value === "map" || value === "overview" ? value : "catalog";
              setPaneState(pane);
              update({ ...current.current, pane, ...(pane === "catalog" ? { section: value as Section } : {}) });
            }} />}><Icon className={embedded ? "size-4" : "size-5"} /></TooltipTrigger><TooltipContent side={embedded ? "bottom" : "right"}>{label}</TooltipContent></Tooltip>;
          })}
        </div></TooltipProvider>;
  const sidebar = <div className="flex h-full min-h-0 flex-col">
        {panel && goOpen && <div className="border-b p-2"><Input autoFocus onFocus={(event) => event.target.select()} className="h-7 font-mono text-xs" aria-label={t("file_go")} placeholder={t("file_go")} value={go} onChange={(event) => setGo(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") jump(); else if (event.key === "Escape") setGoOpen(false); }} onBlur={() => setGoOpen(false)} /></div>}
        {embedded && categories}
        <ResizablePanelGroup autoSaveId={`binary-sidebar:${file.id}`} orientation="vertical" className="min-h-0 flex-1 bg-sidebar/30">
          <ResizablePanel id="catalog" defaultSize="68%" minSize="120px">
        {(pane === "overview" || kind === "hex") && analysis ? <div className="h-full overflow-auto [&_dl]:grid-cols-1 [&_dd]:mb-2 [&_dd]:min-w-0"><Info file={file} embedded={embedded} info={analysis.info} navigate={navigate} /></div> : pane === "map" && analysis?.image ? <MemoryMap heading={!contextual} image={analysis.image} navigate={navigate} select={setSelection} /> :
            <div className="flex h-full min-w-0 flex-col">
              {analysis?.lists[section] && <><div className="flex shrink-0 items-center gap-1 border-b p-2"><div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 h-3.5 w-3.5 text-muted-foreground" /><Input data-search
                className="h-7 pl-7 pr-7 text-xs" placeholder={t("search")} aria-label={t("search")} value={search} onChange={(e) => setSearch(e.target.value)} />{search && <button type="button" aria-label="Clear search" title="Clear search" className="absolute right-1 top-1 flex size-5 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground" onClick={(event) => { setSearch(""); event.currentTarget.parentElement?.querySelector("input")?.focus(); }}><X className="size-3" /></button>}</div></div>{section === "libraries" ? <div className="min-h-0 flex-1 overflow-auto">{items.length ? <ul aria-label="Libraries" className="divide-y divide-border/40">{items.map((item) => <li key={item.id} className="select-text break-all px-3 py-2 font-mono text-xs" title={item.name}>{item.name}</li>)}</ul> : <p role="status" className="p-3 text-xs text-muted-foreground">{t("no_results")}</p>}</div> : section === "commands" ? <CommandTree items={items} /> : section === "contents" ? <ArchiveTree items={items} selected={active?.section === "contents" ? active.item : undefined} search={search} onSelect={(item) => preview({ section: "contents", item: item.id })} /> : analysis?.bytecode && section === "types" ? <PackageTree items={analysis.lists.types ?? []} search={search} selected={selectedFunction} onSelect={(item) => preview({ section: "functions", item: item.id })} /> : <Listing canSelect={(item) => !!route({ section, item: item.id })} details={section === "xrefs" || section === "components"} items={items} selected={section === "functions" ? selectedFunction : active?.section === section ? active.item : undefined} onSelect={(item) => preview({ section, item: item.id })} />}</>}
            </div>}
          </ResizablePanel>
          {analysis?.references && <><ResizableHandle /><ResizablePanel id="references" defaultSize="32%" minSize="96px" maxSize="60%"><AddressXrefs file={file} analysis={analysis} item={selection ?? cursorItem} navigate={navigate} /></ResizablePanel></>}
        </ResizablePanelGroup>
  </div>;
  return <div data-file-id={file.id} className="flex h-full min-h-0 flex-col @container" tabIndex={-1} onKeyDownCapture={(event) => {
    const target = event.target as HTMLElement;
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey || target.closest("input, textarea, [contenteditable=true], [role=dialog], [role=menu]")) return;
    const saved = current.current.history[current.current.cursor];
    const targetLocation = saved?.section === "overview" ? active : saved;
    if (targetLocation?.section !== "functions") return;
    if (event.code === "Space" && analysis?.graph) {
      event.preventDefault(); event.stopPropagation();
      event.currentTarget.focus();
      switchMode(targetLocation, modeAt(targetLocation) === "disassembly" ? "graph" : "disassembly");
    } else if (event.key.toLowerCase() === "d" && analysis?.decompile) {
      event.preventDefault(); event.stopPropagation(); event.currentTarget.focus(); switchMode(targetLocation, "decompiled");
    }
  }}>

    {analysis?.restricted && <p role="status" className="shrink-0 border-b px-3 py-2 text-xs text-muted-foreground">{analysis.restricted}</p>}
    {panel && createPortal(sidebar, panel.sidebar)}
    {panel && createPortal(<div className="flex h-full w-full items-center">
      <Menubar aria-label="File analysis menu" className="flex h-full w-full items-center">
        {fileMenu}
        <DropdownMenu><DropdownMenuTrigger className={menuTrigger}>View</DropdownMenuTrigger><DropdownMenuContent className="w-52">
          {disassembly && <DropdownMenuItem onClick={() => navigate(disassembly)}>Disassembly</DropdownMenuItem>}
          <DropdownMenuItem onClick={() => navigate({ section: "bytes", item: address(hexOffset) })}>Hex</DropdownMenuItem>
          {!!analysis?.image && <DropdownMenuItem onClick={() => navigate({ section: "checksec" })}>Checksec</DropdownMenuItem>}
          {tableViews.map((view) => <DropdownMenuItem key={view.section} onClick={() => navigate({ section: view.section })}>{view.label}</DropdownMenuItem>)}
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={() => setPane("overview")}>Overview</DropdownMenuItem>
          {!!analysis?.image && <DropdownMenuItem onClick={() => setPane("map")}>Memory map</DropdownMenuItem>}
        </DropdownMenuContent></DropdownMenu>
        <DropdownMenu><DropdownMenuTrigger className={menuTrigger}>Go</DropdownMenuTrigger><DropdownMenuContent className="w-52">
          <DropdownMenuItem disabled={state.cursor <= 0} onClick={() => history(-1)}>{t("file_back")}</DropdownMenuItem>
          <DropdownMenuItem disabled={state.cursor >= state.history.length - 1} onClick={() => history(1)}>{t("file_forward")}</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem disabled={!analysis?.linear} onClick={() => { setGo(currentAddress === undefined ? "" : address(currentAddress)); setGoOpen(true); }}>Go to address</DropdownMenuItem>
        </DropdownMenuContent></DropdownMenu>
        <DropdownMenu><DropdownMenuTrigger className={menuTrigger}>{t("file_bookmarks")}</DropdownMenuTrigger><DropdownMenuContent className="w-64">
          {bookmarkAction}
          {state.bookmarks.length > 0 && <><DropdownMenuSeparator />{bookmarkItems}</>}
        </DropdownMenuContent></DropdownMenu>
      </Menubar>
    </div>, panel.actions)}
    {panel && createPortal(<div role="toolbar" aria-label="Analysis history" className="flex items-center">{historyControls}</div>, panel.history)}
    {historyHost && createPortal(historyControls, historyHost)}
    {actionsHost && createPortal(fileControls, actionsHost)}
    {((embedded && !panel) || !tabs.length) && <div className="h-8 shrink-0 border-b">{controls}</div>}
    <div className="flex min-h-0 flex-1">
    {!embedded && categories}
    {!embedded && !contextual && <nav aria-label="Analysis sidebar" className="flex w-14 shrink-0 flex-col items-center gap-1 border-r bg-sidebar/50 py-2 [&>button]:relative [&>button]:size-11 [&>button]:text-muted-foreground [&>button>svg]:size-5 [&>button[aria-pressed=true]]:bg-primary/15 [&>button[aria-pressed=true]]:text-primary [&>button[aria-pressed=true]]:after:absolute [&>button[aria-pressed=true]]:after:inset-y-2 [&>button[aria-pressed=true]]:after:left-0 [&>button[aria-pressed=true]]:after:w-0.5 [&>button[aria-pressed=true]]:after:rounded-full [&>button[aria-pressed=true]]:after:bg-primary">
      {analysis?.lists.functions && <Button variant="ghost" size="icon-sm" aria-label="Browse functions" title="Functions" aria-pressed={pane === "catalog" && section === "functions"} onClick={() => { setPane(pane === "catalog" && section === "functions" ? null : "catalog"); update({ ...current.current, section: "functions" }); }}><Braces className="size-4" /></Button>}
      {analysis?.image && <Button variant="ghost" size="icon-sm" aria-label="Memory map" title="Memory map" aria-pressed={pane === "map"} onClick={() => setPane(pane === "map" ? null : "map")}><Map className="size-4" /></Button>}
      {catalogs.filter((entry) => entry !== "functions").map((entry) => { const Icon = catalogIcons[entry as keyof typeof catalogIcons] ?? Layers; return <Button key={entry} variant="ghost" size="icon-sm" aria-label={`Browse ${t(`file_section_${entry}`).toLowerCase()}`} title={t(`file_section_${entry}`)} aria-pressed={pane === "catalog" && section === entry} onClick={() => { setPane(pane === "catalog" && section === entry ? null : "catalog"); update({ ...current.current, section: entry }); }}><Icon className="size-4" /></Button>; })}
      <div className="my-1 w-5 border-t" />
      <Button variant="ghost" size="icon-sm" aria-label="Binary overview" title="Overview" aria-pressed={pane === "overview"} onClick={() => setPane(pane === "overview" ? null : "overview")}><InfoIcon className="size-4" /></Button>
    </nav>}
    <ResizablePanelGroup autoSaveId={embedded || pane ? `binary-width:${file.id}` : undefined} orientation="horizontal" className="min-w-0 flex-1">
      {!panel && (embedded || pane) && <><ResizablePanel id="sidebar" defaultSize={pane === "map" ? "360px" : "280px"} minSize="200px" maxSize="480px" groupResizeBehavior="preserve-pixel-size" className="min-w-0 overflow-hidden">
        {sidebar}

      </ResizablePanel>
      <ResizableHandle /></>}
      <ResizablePanel id="documents" minSize="30%" className="min-w-0 overflow-hidden">
        {error ? <div role="alert" className="space-y-3 p-4 text-sm"><p className="text-destructive">{error}</p><Button variant="outline" size="sm" onClick={() => setAttempt((n) => n + 1)}>{t("reload")}</Button><Button variant="outline" size="sm" onClick={() => update({ ...initial(), kind: "hex" })}>Open in Hex</Button>{location.section === "bytes" && <Bytes file={file} onCommit={commitBytes} />}</div> : !analysis ? <p role="alert" className="p-4 text-sm text-destructive">Analysis unavailable</p> : !tabs.length ? <div className="flex h-full items-center justify-center text-sm text-muted-foreground">Select an entry to preview</div> : <AnalysisTabs scope={`${file.id}:${kind}${panel ? ":linked" : ""}`} linked={!!panel} controls={panel ? fileControls : embedded ? undefined : controls} pinHex={!!analysis.linear || kind === "hex"} tabs={tabs} active={active} label={(tab) => {
          if (tab.section === "bytes") return analysis.linear || kind === "hex" ? "Hex" : t("file_section_bytes");
          if (tab.section === "checksec") return "Checksec";
          if (tab.section === "overview") return "Overview";
          const name = (tab.section === "findings" ? "Finding / " : "") + (itemAt(tab)?.name || (tab.item ? `${tab.section} #${tab.item}` : t(`file_section_${tab.section}`)));
          if (tab.section !== "functions") return name;
          const mode = modeAt(tab);
          return mode === "disassembly" ? t("file_mode_disassembly") : `${name} · ${t(`file_mode_${mode}`)}`;
        }} select={navigate} close={(tab) => update(dismiss({ ...current.current, tabs }, tab))}>{(tab, toolbar) => {
          const item = itemAt(tab);
          return tab.section === "checksec" ? <Checksec file={{ ...file, kind }} /> : tab.section === "strings" && analysis.strings && !analysis.lists.strings ? <Strings file={file} analysis={analysis} select={setSelection} open={(offset) => navigate({ section: "bytes", item: address(offset) })} /> : isTableSection(tab.section) && !tab.item ? <BinaryTable kind={tab.section} items={analysis.lists[tab.section] ?? []} scope={file.id} references={analysis.references ? (entry) => { const target = tab.section === "findings" ? analysis.lists.strings?.find((value) => value.id === (entry as Finding).source.item) ?? entry : entry; return analysis.references!(target, tab.section === "findings" ? "strings" : tab.section); } : undefined} navigate={(entry) => navigate({ section: "functions", item: entry.id })} /> : tab.section === "overview" ? <div className="h-full overflow-auto"><Info file={file} embedded={embedded} info={analysis.info} navigate={navigate} /></div> : tab.section === "bytes" ? <Bytes file={file} onCommit={commitBytes} offset={tab.item ? Number(tab.item) : undefined} onOffset={analysis.linear ? (offset) => { if (current.current.offset !== offset) { setSelection(undefined); update({ ...current.current, offset }); } } : undefined} /> : item && tab.section === "contents" ? <ArchivePreview key={item.id} archive={file.id} analysis={analysis} item={item} toolbar={toolbar} /> : item ? <Detail view={modeAt(tab)} switchMode={(mode) => switchMode(tab, mode)} options={codeOptions} configure={(patch) => update({ ...state, ...patch })} rename={rename} toolbar={toolbar} file={file} analysis={analysis} item={item} location={tab} navigate={navigate} minimap={setMinimapViewport} onMinimap={setMapState} /> : <p className="p-3 text-xs text-muted-foreground">Item no longer available</p>;
        }}</AnalysisTabs>}

      </ResizablePanel>
    </ResizablePanelGroup>
    {analysis?.linear && <aside aria-label="Binary minimap" className="flex w-20 shrink-0 self-stretch">{mapState && <LiveMinimap {...mapState} onSeek={(item) => navigate({ section: "functions", item, mode: "disassembly" })} />}</aside>}
    {analysis?.bytecode && <DisassemblyMinimap sections={(analysis.lists.sections ?? []).map((s) => ({ name: s.name, vaddr: s.address ?? 0, size: s.size ?? 0, perm: "r--" }))} functions={(analysis.lists.functions ?? []).filter((f) => f.address !== undefined).map((f) => ({ addr: f.address!, size: f.size ?? 0, name: f.name }))} currentAddr={disassemblyAddress === undefined ? undefined : address(disassemblyAddress)} viewport={minimapViewport} onSeek={(item) => navigate({ section: "functions", item, mode: "disassembly" })} />}
    </div>
    {!embedded && status && createPortal(<footer aria-label="Binary status" className="flex h-6 shrink-0 items-center gap-4 px-3 text-[10px] text-muted-foreground"><span className="truncate">{file.name}</span><span>{formatSize(file.data.byteLength)}</span><span className="ml-auto flex items-center gap-4">{active?.section === "functions" ? <>{analysis?.graph && <span><kbd>Space</kbd> {modeAt(active) !== "disassembly" ? "Linear" : "Graph"}</span>}{analysis?.decompile && <span><kbd>D</kbd> Decompile</span>}<span><kbd>G</kbd> Go to address</span></> : active?.section === "strings" && analysis?.strings && !analysis.lists.strings ? <span>Double-click: Open bytes</span> : null}<span>{String(analysis?.info.arch ?? kind)}</span></span>{currentAddress !== undefined && <span className="font-mono text-foreground">{address(currentAddress)}</span>}<span>Snapshot</span></footer>, status)}
  </div>;
}

function AddressXrefs({ file, analysis, item, navigate }: { file: File; analysis: Analysis; item?: Item; navigate(location: Location): void }) {
  const target = item;
  const refs = useQuery({ queryKey: ["file-address-refs", file.id, analysis.referenceKey, target?.address, target?.id], queryFn: () => analysis.references!(target!, "functions"), enabled: target?.address !== undefined, staleTime: Infinity });
  return <div aria-label="Cross references" className="flex h-full min-h-0 flex-col">
    <div className="flex h-8 shrink-0 items-center gap-2 border-b px-3 text-[11px]"><span className="font-medium">Xrefs</span>{target && <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground" title={target.name}>{target.name}</span>}{target?.address !== undefined && <span className="shrink-0 font-mono text-muted-foreground">{address(target.address)}</span>}<span className="tabular-nums text-muted-foreground">{refs.data?.length ?? (refs.isLoading ? "…" : 0)}</span></div>
    {refs.error ? <p role="alert" className="p-3 text-xs text-destructive">{refs.error.message}</p> : refs.isLoading ? <div className="flex min-h-0 flex-1 items-center justify-center"><Loader2 className="size-4 animate-spin text-muted-foreground" /></div> : <Listing details items={refs.data ?? []} onSelect={(ref) => navigate({ section: "functions", item: ref.id, mode: "disassembly" })} />}
  </div>;
}

function Info({ file, embedded, info, navigate }: { file?: File; embedded?: boolean; info: Record<string, unknown>; navigate(location: Location): void }) {
  const labels: Record<string, string> = { format: "Format", version: "Bytecode version", sourceHash: "Source hash", fileLength: "Bytecode size", globalCodeIndex: "Entry function", functionCount: "Functions", stringCount: "Strings", identifierCount: "Identifiers", overflowStringCount: "Overflow strings", regExpCount: "Regular expressions", cjsModuleCount: "CommonJS modules", hasAsync: "Async functions", staticBuiltins: "Static builtins" };
  const value = (key: string, entry: unknown) => key === "fileLength" && typeof entry === "number" ? formatSize(entry) : typeof entry === "boolean" ? entry ? "Yes" : "No" : typeof entry === "number" ? entry.toLocaleString() : typeof entry === "object" ? JSON.stringify(entry, null, 2) : String(entry);
  return <section className="p-4"><h2 className="mb-4 text-sm font-medium">Overview</h2><dl className="grid max-w-3xl grid-cols-[max-content_minmax(0,1fr)] gap-x-8 gap-y-2 text-xs">{file && <><div className="contents"><dt className="text-muted-foreground">File</dt><dd className="break-all font-mono">{file.name}</dd></div><div className="contents"><dt className="text-muted-foreground">Storage</dt><dd>{file.saved === false ? "Temporary" : "Saved to Binaries"}</dd></div><div className="contents"><dt className="text-muted-foreground">Size</dt><dd>{formatSize(file.data.byteLength)}</dd></div>{file.source.session && <div className="contents"><dt className="text-muted-foreground">Source</dt><dd>{file.source.session.label}</dd></div>}{file.source.path && <div className="contents"><dt className="text-muted-foreground">Path</dt><dd className="break-all font-mono">{file.source.path}</dd></div>}{file.source.parent && <div className="contents"><dt className="text-muted-foreground">Container</dt><dd><Link target={embedded ? "_blank" : undefined} rel="noopener" className="underline" to={`/files/${file.source.parent}`}>Open container</Link></dd></div>}</>}{Object.entries(info).filter(([, entry]) => entry !== undefined && entry !== null && entry !== "").map(([name, entry]) => <div key={name} className="contents"><dt className="text-muted-foreground">{labels[name] ?? name.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, (c) => c.toUpperCase())}</dt><dd className="whitespace-pre-wrap break-all font-mono">{name === "globalCodeIndex" && typeof entry === "number" ? <button type="button" className="underline decoration-muted-foreground/50 underline-offset-2 hover:text-primary" onClick={() => navigate({ section: "functions", item: String(entry) })}>#{entry}</button> : value(name, entry)}</dd></div>)}</dl></section>;
}

function Detail({ view, switchMode, file, analysis, item, location, navigate, toolbar, options, configure, rename, minimap, onMinimap }: { view: Mode; switchMode(mode: Mode): void; onMinimap(state: MinimapState): void; options: State; configure(patch: Partial<State>): void; rename(item: Item, name: string): Promise<void>; toolbar: HTMLElement | null; file: File; analysis: Analysis; item: Item; location: Location; navigate(location: Location): void; minimap(viewport: { start: number; end: number } | undefined): void }) {
  const { t } = useTranslation();
  const [usesOpen, setUsesOpen] = useState(false);
  const [renameOpen, setRenameOpen] = useState(false);
  const [renameTarget, setRenameTarget] = useState<Item>();
  const [addresses, setAddresses] = useState(true);
  const [runtime] = useState(() => crypto.randomUUID());
  const follow = (value: number) => {
    if (!Number.isSafeInteger(value) || value < 0) { toast.error("Address is outside the supported range"); return; }
    if (analysis.bytecode) { navigate({ section: "functions", item: address(value), mode: "disassembly" }); return; }
    const region = analysis.image && [...analysis.image.sections, ...analysis.image.segments].find((s) => value >= Number(s.address) && value - Number(s.address) < s.file_size);
    if (!region) { toast.error("Address is outside the file-backed image"); return; }
    if (region.permissions.includes("x")) navigate({ section: "functions", item: address(value), mode: "disassembly" });
    else navigate({ section: "bytes", item: address(region.offset + value - Number(region.address)) });
  };
  const mode = view;
  const finding = location.section === "findings" ? item as Finding : undefined;
  const referenceItem = finding ? analysis.lists.strings?.find((value) => value.id === finding.source.item) ?? item : item;
  const binary = location.section === "functions" && mode === "disassembly" && !!(analysis.bytecode || analysis.image);
  const code = useQuery({ queryKey: ["file-code", file.id, runtime, item.id, mode, options.bytes], queryFn: ({ signal }) => mode === "decompiled" && analysis.decompile ? analysis.decompile(item, signal) : analysis.disassemble(item, { bytes: options.bytes }), enabled: location.section === "functions" && mode !== "graph" && !binary, gcTime: 0, staleTime: Infinity });
  const graph = useQuery({ queryKey: ["file-graph", file.id, runtime, item.id], queryFn: () => analysis.graph!(item), enabled: location.section === "functions" && mode === "graph" && !!analysis.graph, gcTime: 0, staleTime: Infinity });
  const edges = useMemo(() => graph.data?.edges.map((edge) => ({ ...edge, type: edge.type ?? "unconditional" })) ?? [], [graph.data]);
  const refs = useQuery({ queryKey: ["file-refs", file.id, runtime, location.section, item.id], queryFn: () => analysis.references!(referenceItem, finding ? "strings" : location.section), enabled: !!analysis.references && ["strings", "findings"].includes(location.section), gcTime: 0, staleTime: Infinity });
  const uses = useQuery({ queryKey: ["file-uses", file.id, runtime, item.id], queryFn: () => analysis.uses!(item), enabled: !!analysis.uses && location.section === "functions" && usesOpen, staleTime: Infinity });
  const codeText = useMemo(() => plain(code.data ?? ""), [code.data]);
  const text = location.section === "functions" ? codeText : location.section === "strings" ? item.name : finding ? finding.value : item.detail ?? item.name;
  const references = analysis.references && <div className="flex shrink-0 flex-col border-t" style={{ height: 34 + Math.min(refs.data?.length ?? 0, 7) * 30 + (refs.error ? 32 : 0) }}><div className="px-3 py-2 text-[11px] text-muted-foreground">{t("file_references")} / {refs.data?.length ?? "…"}</div>{refs.error && <p role="alert" className="px-3 pb-2 text-xs text-destructive">{refs.error.message}</p>}{!!refs.data?.length && <Listing items={refs.data} onSelect={(ref) => navigate({ section: "functions", item: ref.id })} />}</div>;
  const graphView = graph.isLoading ? <Loader2 className="m-4 size-4 animate-spin" /> : graph.error ? <p role="alert" className="p-4 text-xs text-destructive">{graph.error.message}</p> : graph.data ? <CFGView nodes={graph.data.nodes} edges={edges} fnName={item.name} onAddress={analysis.image ? (value) => follow(Number(value)) : undefined} /> : <p className="p-4 text-xs">{t("no_results")}</p>;
  const codeView = code.isLoading ? <Loader2 className="m-4 size-4 animate-spin" /> : code.error ? <p role="alert" className="p-4 text-xs text-destructive">{code.error.message}</p> : mode === "disassembly" && analysis.hermes ? <HermesDisasm raw={text} strings={analysis.hermes.strings} functions={analysis.hermes.functions} showAddresses={addresses} onFuncClick={(id) => navigate({ section: "functions", item: String(id) })} /> : <Code text={text} language={mode === "decompiled" ? analysis.language ?? "c" : "assembly"} />;
  return <div className="flex h-full min-h-0 flex-col">
    {renameOpen && <RenameDialog open onOpenChange={setRenameOpen} currentName={(renameTarget ?? item).name} address={address((renameTarget ?? item).address ?? 0)} onRename={(name) => void rename(renameTarget ?? item, name)} />}
    {toolbar && createPortal(<div className="flex items-center gap-1 text-xs">
      {analysis.hermes && location.section === "functions" && mode === "disassembly" && <Button variant="ghost" size="icon-xs" title="Instruction addresses" aria-label="Instruction addresses" aria-pressed={addresses} onClick={() => setAddresses((value) => !value)}><List className="size-3.5" /></Button>}
      {binary && analysis.linear ? <Button size="icon-xs" variant="ghost" title="Opcode bytes" aria-label="Opcode bytes" aria-pressed={!!options.bytes} onClick={() => configure({ bytes: !options.bytes })}><Binary className="size-3.5" /></Button> : ((analysis.bytecode || analysis.image) || mode !== "graph" || location.section !== "functions") && <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-xs" variant="ghost" aria-label="Document actions" title="Document actions" />}><Ellipsis className="size-3.5" /></DropdownMenuTrigger><DropdownMenuContent align="end" className="min-w-52 whitespace-nowrap">
        {binary && <DropdownMenuCheckboxItem checked={!!options.bytes} onCheckedChange={(bytes) => configure({ bytes })}>Opcode bytes</DropdownMenuCheckboxItem>}
        {(analysis.bytecode || analysis.image) && location.section === "functions" && <DropdownMenuItem onClick={() => { setRenameTarget(undefined); setRenameOpen(true); }}><Pencil className="size-4" />Rename function</DropdownMenuItem>}
        {!binary && !(mode === "graph" && location.section === "functions") && <><DropdownMenuItem onClick={() => void navigator.clipboard.writeText(text).catch((error) => toast.error(String(error)))}><Copy className="size-4" />{t("copy")}</DropdownMenuItem><DropdownMenuItem onClick={() => download(text, `${file.name}-${item.id}.txt`)}><Download className="size-4" />{t("file_export")}</DropdownMenuItem></>}
      </DropdownMenuContent></DropdownMenu>}
    </div>, toolbar)}
    <div className="relative min-h-0 flex-1">
    {location.section === "functions" && (analysis.graph || analysis.decompile) && <div role="group" aria-label="Code view" className="absolute right-3 top-3 z-20 flex items-center gap-0.5 rounded-md border bg-popover/95 p-1 shadow-md">
      <Button size="sm" variant="ghost" aria-label="Linear view" onClick={() => switchMode("disassembly")}>Linear{analysis.graph && mode !== "disassembly" && <kbd className="ml-1 rounded border border-border/60 px-1 text-[10px] font-normal text-muted-foreground">Space</kbd>}</Button>
      {analysis.graph && <Button size="sm" variant="ghost" aria-label="Open graph view" onClick={() => switchMode("graph")}>Graph{mode === "disassembly" && <kbd className="ml-1 rounded border border-border/60 px-1 text-[10px] font-normal text-muted-foreground">Space</kbd>}</Button>}
      {analysis.decompile && <Button size="sm" variant="ghost" aria-label="Open decompiler view" onClick={() => switchMode("decompiled")}>Decompile<kbd className="ml-1 rounded border border-border/60 px-1 text-[10px] font-normal text-muted-foreground">D</kbd></Button>}
    </div>}
    {binary && analysis.linear ? <NativeLinear comments={options.comments} comment={(value, text) => { const comments = { ...options.comments }; const offset = (BigInt(value) - BigInt(analysis.image!.info.base)).toString(16); if (text) comments[offset] = text; else delete comments[offset]; configure({ comments }); }} analysis={analysis} item={item} bytes={!!options.bytes} navigate={navigate} rename={(value) => { const target = analysis.lists.functions?.find((fn) => fn.address === Number(value)); setRenameTarget(target ?? { id: value, address: Number(value), name: analysis.linear?.symbol(value) ?? value }); setRenameOpen(true); }} follow={follow} onViewport={minimap} onMinimap={onMinimap} /> : binary ? <BinaryDisassembly analysis={analysis} fileId={file.id} functions={analysis.lists.functions ?? []} selected={item} bytes={!!options.bytes} onSelect={(next) => navigate({ section: "functions", item: next.id, mode: "disassembly" })} onViewport={minimap} onFollow={follow} /> : <div className="h-full overflow-auto">
      {finding && <div className="space-y-2 border-b p-3 text-xs"><span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">{finding.category} / candidate</span><p>{finding.reason}</p><Button size="sm" variant="ghost" onClick={() => navigate(finding.source)}>Source string #{finding.source.item}</Button></div>}
      {location.section === "contents" ? <ArchivePreview archive={file.id} analysis={analysis} item={item} toolbar={toolbar} /> : location.section === "commands" ? <CommandTree items={[item]} expanded /> : location.section === "functions" ? mode === "graph" ? graphView : codeView : item.properties ? <Metadata item={item} /> : <pre className="whitespace-pre-wrap break-all p-4 font-mono text-xs leading-5">{text || '""'}</pre>}
      {(location.section === "strings" || finding) && <>{references}<RuntimeEvidence file={file} value={text} location={location} /></>}
      {item.links?.map((link) => <button key={`${link.location.section}:${link.location.item}`} type="button" className="block w-full px-4 py-1 text-left font-mono text-xs hover:bg-accent" onClick={() => navigate(link.location)}>{link.label}</button>)}
      {item.members?.map((member) => <button type="button" key={member.id} className="block w-full px-4 py-1 text-left font-mono text-xs hover:bg-accent" onClick={() => navigate({ section: "functions", item: member.id })}>{member.name}</button>)}
    </div>}
    </div>
    {location.section === "functions" && analysis.uses && <details open={usesOpen} onToggle={(event) => setUsesOpen(event.currentTarget.open)} className="shrink-0 border-t text-xs"><summary className="cursor-pointer px-3 py-2 text-muted-foreground">Uses / {uses.data?.length ?? "…"}</summary>{usesOpen && <div className="max-h-48 overflow-auto">{uses.error && <p role="alert" className="px-3 py-2 text-destructive">{uses.error.message}</p>}{(uses.data ?? []).map((link) => <button key={`${link.section}:${link.item.id}`} type="button" className="flex w-full min-w-0 items-center gap-3 px-3 py-1 text-left hover:bg-accent" onClick={() => navigate({ section: link.section, item: link.item.id })}><span className="shrink-0 text-[10px] text-muted-foreground">{link.section === "strings" ? link.item.detail : "function"} #{link.item.id}</span><span className="truncate font-mono">{link.item.name}</span></button>)}</div>}</details>}
  </div>;
}
