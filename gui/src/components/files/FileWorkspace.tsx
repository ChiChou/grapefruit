import { Components, FlutterDetail } from "./FlutterDetail";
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
import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ArrowLeft, ArrowRight, Binary, Bookmark, ChevronDown, Pencil, Copy, Download, Ellipsis, ExternalLink, List, Loader2, PanelsTopLeft, Pin, RefreshCw, Search } from "lucide-react";
import { toast } from "sonner";
import type { IDockviewPanelProps } from "dockview";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem, DropdownMenuCheckboxItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger } from "@/components/ui/dropdown-menu";
import { ResizablePanel, ResizablePanelGroup, ResizableHandle } from "@/components/ui/resizable";
import { CFGView } from "@/components/shared/CFGView";
import { useTitle } from "../layout/Shell";
import * as store from "@/lib/analysis/store";
import { open } from "@/lib/analysis/adapters";
import { bookmark, initial, visit, reuse, address, same, documents, dismiss, key } from "@/lib/analysis/model";
import { fetchFile } from "@/lib/analysis/source";
import type { Analysis, File, Item, Kind, Location, Mode, Section, State } from "@/lib/analysis/types";
import { formatSize } from "@/lib/explorer";
import { useChanges, download } from "./data";
import { Bytes, Listing } from "./Listing";

const tableSections = ["sections", "strings", "imports", "exports", "findings"] as const satisfies readonly Section[];
const isTableSection = (section: Section): section is typeof tableSections[number] => (tableSections as readonly Section[]).includes(section);

export function FilePage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  return <FileWorkspace key={id} id={id} onOpen={(id) => navigate(`/files/${id}`)} />;
}

export function FileTab({ params, api }: IDockviewPanelProps<{ id: string }>) {
  return <FileWorkspace key={params.id} id={params.id} embedded onOpen={(id, name) => { api.updateParameters({ id }); api.setTitle(name); }} />;
}

function Loading() {
  return <div role="status" aria-label="Analyzing" className="flex h-full items-center justify-center gap-2 text-xs text-muted-foreground"><Loader2 className="size-4 animate-spin" /><span>Analyzing</span></div>;
}

export function FileWorkspace({ id, embedded = false, onOpen }: { id: string; embedded?: boolean; onOpen(id: string, name: string): void }) {
  const { t } = useTranslation();
  const file = useQuery({ queryKey: ["file", id], queryFn: () => store.file(id), staleTime: Infinity });
  const state = useQuery({ queryKey: ["file-state", id], queryFn: () => store.state(id), staleTime: Infinity });
  useChanges();
  if (file.error || state.error) return <p role="alert" className="p-4 text-sm text-destructive">{file.error?.message || state.error?.message}</p>;
  if (file.isLoading || state.isLoading) return <Loading />;
  if (!file.data) return <div className="p-4 text-sm"><p>{t("file_missing")}</p><Link className="text-primary" target={embedded ? "_blank" : undefined} rel="noopener" to="/files">{t("file_workspaces")}</Link></div>;
  return <Content file={file.data} state={state.data ?? initial()} embedded={embedded} onOpen={onOpen} />;
}

function Content({ file, state, embedded, onOpen }: { file: File; state: State; embedded: boolean; onOpen(id: string, name: string): void }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [raw, setAnalysis] = useState<Analysis>();
  const analysis = useMemo<Analysis | undefined>(() => raw ? { ...raw, lists: { ...Object.fromEntries(Object.entries(raw.lists).map(([section, items]) => [section, items?.map((item) => state.names?.[item.id] && section === "functions" ? { ...item, name: state.names[item.id] } : item)])), ...(raw.lists.strings ? { findings: findings(raw.lists.strings) } : {}) } } : undefined, [raw, state.names]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);
  const [searches, setSearches] = useState<Record<string, string>>({});
  const [go, setGo] = useState("");
  const [goOpen, setGoOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [minimapViewport, setMinimapViewport] = useState<{ start: number; end: number }>();
  const kind = state.kind ?? file.kind;
  const location = state.history[state.cursor] ?? { section: "overview" };
  const sections = Object.keys(analysis?.lists ?? {}) as Section[];
  const catalogs: Section[] = sections.filter((entry) => !isTableSection(entry));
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
    void store.state(file.id).then(async (saved) => {
      const value = await open(file, kind, controller.signal, saved.names);
      const next = value.hydrate ? { ...value, lists: { ...value.lists, ...await value.hydrate() } } : value;
      if (controller.signal.aborted) return;
      const functions = [...(next.lists.functions ?? []), ...(next.lists.types ?? []).flatMap((type) => type.members ?? [])];
      const location = saved.history[saved.cursor];
      const selected = location?.section === "functions" ? functions.find((item) => item.id === location.item) : undefined;
      const item = selected ?? functions[0];
      if (item) await Promise.allSettled([
        client.ensureQueryData({ queryKey: ["file-code", file.id, "linear", item.id, !!saved.bytes], queryFn: () => next.disassemble(item, { bytes: !!saved.bytes }), staleTime: Infinity }),
        ...(item.address === undefined ? [] : [client.ensureQueryData({ queryKey: ["file-address-refs", file.id, item.id], queryFn: () => next.references(item, "functions"), staleTime: Infinity })]),
      ]);
      if (!controller.signal.aborted) setAnalysis(next);
    }).catch((error: unknown) => { if (!controller.signal.aborted) setError(String(error)); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [file, kind, attempt, client]);
  const update = (next: State) => {
    setSaving(true);
    void store.saveState(file.id, next).then(() => client.setQueryData(["file-state", file.id], next))
      .catch((error) => toast.error(String(error))).finally(() => setSaving(false));
  };
  const navigate = (next: Location) => update(visit(state, next));
  const preview = (next: Location) => update(reuse(state, next));
  const allFunctions = useMemo(() => [...(analysis?.lists.functions ?? []), ...(analysis?.lists.types ?? []).flatMap((type) => type.members ?? [])], [analysis]);
  const deferredSearch = useDeferredValue(search.toLowerCase());
  const items = useMemo(() => (analysis?.lists[section] ?? []).filter((item) => `${item.name} ${item.detail ?? ""} #${item.id} ${item.address === undefined ? "" : address(item.address)}`.toLowerCase().includes(deferredSearch)), [analysis, section, deferredSearch]);
  const itemAt = (entry: Location) => analysis?.lists[entry.section]?.find((item) => item.id === entry.item)
    ?? (entry.section === "functions" ? allFunctions.find((item) => item.id === entry.item)
      ?? (/^0x[\da-f]+$/i.test(entry.item ?? "") ? { id: entry.item!, name: entry.item!, address: Number(entry.item) } : undefined) : undefined);
  const savedTabs = documents(state);
  const disassembly = savedTabs.find((tab) => key(tab) === "functions:disassembly") ?? (allFunctions[0] ? { section: "functions" as const, item: allFunctions[0].id, mode: "disassembly" as const } : undefined);
  const disassemblyAddress = disassembly ? itemAt(disassembly)?.address : undefined;
  const tabs = disassembly ? [disassembly, ...savedTabs.filter((tab) => key(tab) !== "functions:disassembly")] : [{ section: "overview" as const }, ...savedTabs];
  const active = location.section === "overview" && disassembly ? disassembly : tabs.find((tab) => key(tab) === key(location)) ?? tabs[0];
  const currentAddress = active?.section === "functions" ? itemAt(active)?.address : undefined;
  const cursorItem = active?.item ? itemAt(active) : undefined;
  const selectedFunction = currentAddress === undefined ? undefined : [...allFunctions].sort((a, b) => (a.address ?? Number.MAX_SAFE_INTEGER) - (b.address ?? Number.MAX_SAFE_INTEGER)).filter((item) => (item.address ?? Number.MAX_SAFE_INTEGER) <= currentAddress).at(-1)?.id;
  const tableViews = [
    { section: "sections", label: "Sections" },
    { section: "strings", label: "Strings" },
    { section: "imports", label: "Imports" },
    { section: "exports", label: "Exports" },
    { section: "findings", label: "Findings" },
  ].filter((view) => analysis?.lists[view.section as Section]?.length) as { section: typeof tableSections[number]; label: string }[];

  async function rename(item: Item, name: string) {
    try {
      await analysis?.native?.rename(item, name);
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
  async function refetch() {
    setBusy(true);
    try { const next = await fetchFile(file.name, file.source); onOpen(next.id, next.name); }
    catch (error) { toast.error(String(error)); }
    finally { setBusy(false); }
  }
  async function extract(item: Item) {
    if (!analysis?.extract) return;
    setBusy(true);
    try {
      const next = await store.save(item.name, await analysis.extract(item), { type: "archive", parent: file.id, path: item.name, session: file.source.session });
      onOpen(next.id, next.name);
    } catch (error) { toast.error(String(error)); }
    finally { setBusy(false); }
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
      if ((!event.ctrlKey && !event.metaKey && event.key.toLowerCase() === "g") || ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "l")) {
        event.preventDefault();
        setGoOpen(true);
      }
    };
    window.addEventListener("keydown", openGo);
    return () => window.removeEventListener("keydown", openGo);
  }, []);
  if (loading) return <Loading />;
  return <div className="flex h-full min-h-0 flex-col @container">
    <header role="toolbar" aria-label="Analysis controls" className="flex h-10 shrink-0 flex-nowrap items-center gap-1 overflow-hidden border-b px-2">
      <Button variant="ghost" size="icon-sm" aria-label={t("file_back")} title={t("file_back")} disabled={state.cursor <= 0} onClick={() => update({ ...state, cursor: state.cursor - 1, section: ["overview", "bytes", ...tableSections].includes(state.history[state.cursor - 1].section) ? section : state.history[state.cursor - 1].section })}><ArrowLeft className="h-4 w-4" /></Button>
      <Button variant="ghost" size="icon-sm" aria-label={t("file_forward")} title={t("file_forward")} disabled={state.cursor >= state.history.length - 1} onClick={() => update({ ...state, cursor: state.cursor + 1, section: ["overview", "bytes", ...tableSections].includes(state.history[state.cursor + 1].section) ? section : state.history[state.cursor + 1].section })}><ArrowRight className="h-4 w-4" /></Button>
      {goOpen ? <Input autoFocus className="mx-1 h-7 min-w-24 max-w-xl flex-1 font-mono text-xs" aria-label={t("file_go")} placeholder={t("file_go")} value={go} onChange={(e) => setGo(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") jump(); else if (e.key === "Escape") setGoOpen(false); }} onBlur={() => setGoOpen(false)} /> : <div className="flex-1" />}
      <Button variant="ghost" size="icon-sm" aria-label={t("file_bookmark")} title={t("file_bookmark")} disabled={saving} aria-pressed={state.bookmarks.some((entry) => same(entry, location))} onClick={() => update(bookmark(state, location))}><Bookmark className={`h-4 w-4 ${state.bookmarks.some((entry) => same(entry, location)) ? "fill-primary text-primary" : ""}`} /></Button>
      <DropdownMenu><DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" aria-label={t("file_bookmarks")} title={t("file_bookmarks")} disabled={!state.bookmarks.length} />}><List className="size-4" /></DropdownMenuTrigger><DropdownMenuContent>{state.bookmarks.map((entry, i) => <DropdownMenuItem key={i} onClick={() => navigate(entry)}>{analysis?.lists[entry.section]?.find((item) => item.id === entry.item)?.name ?? entry.item ?? t(`file_section_${entry.section}`)}</DropdownMenuItem>)}</DropdownMenuContent></DropdownMenu>
      <div role="group" aria-label="Analysis views" className="ml-auto flex shrink-0 items-center gap-1">
        <Button size="icon-sm" variant="ghost" title="Open Hex" aria-label="Open Hex" aria-pressed={location.section === "bytes"} onClick={() => navigate({ section: "bytes" })}><Binary className="size-4" /></Button>
        {tableViews.map((view) => <Button key={view.section} size="sm" variant={location.section === view.section && location.item === undefined ? "secondary" : "ghost"} title={`${view.label} · ${analysis?.lists[view.section]?.length.toLocaleString()}`} aria-label={view.label} aria-pressed={location.section === view.section && location.item === undefined} onClick={() => navigate({ section: view.section })}>{view.label}</Button>)}
        <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-sm" variant="ghost" aria-label="More analysis actions" title="More analysis actions" />}><Ellipsis className="size-4" /></DropdownMenuTrigger><DropdownMenuContent align="end" className="min-w-52">
          <DropdownMenuSub><DropdownMenuSubTrigger>Open as <span className="ml-auto mr-1 text-xs text-muted-foreground">{t(`file_kind_${kind}`)}</span></DropdownMenuSubTrigger><DropdownMenuSubContent>{(["native", "hermes", "flutter", "archive"] as Kind[]).map((value) => <DropdownMenuItem key={value} onClick={() => update({ ...initial(), kind: value })}>{t(`file_kind_${value}`)}</DropdownMenuItem>)}</DropdownMenuSubContent></DropdownMenuSub>
          {file.source.type === "session" && <DropdownMenuItem disabled={busy} onClick={() => void refetch()}><RefreshCw className={`size-4 ${busy ? "animate-spin" : ""}`} />{t("file_fetch_again")}</DropdownMenuItem>}
          <DropdownMenuSeparator />
          <DropdownMenuSub><DropdownMenuSubTrigger><Download className="size-4" />{t("download")}</DropdownMenuSubTrigger><DropdownMenuSubContent>
            <DropdownMenuItem onClick={() => download(file.data, file.name)}>Original bytecode</DropdownMenuItem>
            {analysis?.export && <><DropdownMenuItem disabled={exporting} onClick={() => void exportFile("disassembly")}>Disassembly (.asm)</DropdownMenuItem><DropdownMenuItem disabled={exporting} onClick={() => void exportFile("decompiled")}>JavaScript (.js)</DropdownMenuItem></>}
          </DropdownMenuSubContent></DropdownMenuSub>
          {embedded && <DropdownMenuItem onClick={() => window.open(`/files/${file.id}`, "_blank", "noopener")}><ExternalLink className="size-4" />{t("file_new_window")}</DropdownMenuItem>}
        </DropdownMenuContent></DropdownMenu>
      </div>
    </header>
    <div className="flex min-h-0 flex-1">
    <ResizablePanelGroup orientation="horizontal" className="min-w-0 flex-1">
      <ResizablePanel defaultSize="280px" minSize="200px" maxSize="480px" groupResizeBehavior="preserve-pixel-size" className="min-w-0 overflow-hidden">
        <ResizablePanelGroup orientation="vertical" className="h-full bg-sidebar/30">
          <ResizablePanel defaultSize="68%" minSize="120px">
            <div className="flex h-full min-w-0 flex-col">
              {analysis?.lists[section] && <><div className="flex shrink-0 items-center gap-1 border-b p-2">{catalogs.length > 1 && <DropdownMenu><DropdownMenuTrigger render={<Button size="sm" variant="ghost" className="h-7 max-w-32 shrink-0" />}><span className="truncate">{t(`file_section_${section}`)}</span><ChevronDown className="size-3" /></DropdownMenuTrigger><DropdownMenuContent>{catalogs.map((entry) => <DropdownMenuItem key={entry} onClick={() => entry === "components" ? navigate({ section: entry }) : update({ ...state, section: entry })}>{t(`file_section_${entry}`)}<span className="ml-auto text-[10px] text-muted-foreground">{analysis.lists[entry]?.length ?? 0}</span></DropdownMenuItem>)}</DropdownMenuContent></DropdownMenu>}<div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 h-3.5 w-3.5 text-muted-foreground" /><Input data-search
                className="h-7 pl-7 text-xs" placeholder={t("search")} aria-label={t("search")} value={search} onChange={(e) => setSearch(e.target.value)} /></div></div><Listing details={section === "xrefs" || section === "components"} items={items} selected={section === "functions" ? selectedFunction : active?.section === section ? active.item : undefined} onSelect={(item) => preview({ section, item: item.id })} /></>}
            </div>
          </ResizablePanel>
          {analysis && <><ResizableHandle /><ResizablePanel defaultSize="32%" minSize="96px" maxSize="60%"><AddressXrefs file={file} analysis={analysis} item={cursorItem} navigate={navigate} /></ResizablePanel></>}
        </ResizablePanelGroup>
      </ResizablePanel>
      <ResizableHandle />
      <ResizablePanel minSize="30%" className="min-w-0 overflow-hidden">
        {error ? <div role="alert" className="space-y-3 p-4 text-sm"><p className="text-destructive">{error}</p><Button variant="outline" size="sm" onClick={() => setAttempt((n) => n + 1)}>{t("reload")}</Button>{location.section === "bytes" && <Bytes file={file} />}</div> : !analysis ? <p role="alert" className="p-4 text-sm text-destructive">Analysis unavailable</p> : <AnalysisTabs tabs={tabs} active={active} label={(tab) => {
          const name = (tab.section === "findings" ? "Finding / " : "") + (itemAt(tab)?.name || (tab.item ? `${tab.section} #${tab.item}` : t(`file_section_${tab.section}`)));
          if (tab.section !== "functions") return name;
          const mode = tab.mode ?? "disassembly";
          return mode === "disassembly" ? t("file_mode_disassembly") : `${name} · ${t(`file_mode_${mode}`)}`;
        }} select={navigate} close={(tab) => update(dismiss(state, tab))}>{(tab, toolbar) => {
          const item = itemAt(tab);
          return isTableSection(tab.section) && !tab.item ? <BinaryTable kind={tab.section} items={analysis.lists[tab.section] ?? []} scope={file.id} references={(entry) => { const target = tab.section === "findings" ? analysis.lists.strings?.find((value) => value.id === (entry as Finding).source.item) ?? entry : entry; return analysis.references(target, tab.section === "findings" ? "strings" : tab.section); }} navigate={(entry) => navigate({ section: "functions", item: entry.id })} /> : tab.section === "components" && !tab.item && analysis.flutter ? <Components data={analysis.flutter.sbom} search={searches.components ?? ""} navigate={navigate} /> : tab.section === "overview" ? <div className="h-full overflow-auto"><Info file={file} embedded={embedded} info={analysis.info} navigate={navigate} /></div> : tab.section === "bytes" ? <Bytes file={file} /> : item ? <Detail options={state} configure={(patch) => update({ ...state, ...patch })} rename={rename} toolbar={toolbar} file={file} analysis={analysis} item={item} location={tab} navigate={navigate} busy={busy} extract={extract} minimap={setMinimapViewport} /> : <p className="p-3 text-xs text-muted-foreground">Item no longer available</p>;
        }}</AnalysisTabs>}

      </ResizablePanel>
    </ResizablePanelGroup>
    {analysis?.native && <DisassemblyMinimap cacheKey={file.id} cmd={analysis.native.cmd} isReady currentAddr={disassemblyAddress === undefined ? undefined : address(disassemblyAddress)} viewport={minimapViewport} onSeek={(item) => navigate({ section: "functions", item, mode: "disassembly" })} />}
    </div>
  </div>;
}

function AddressXrefs({ file, analysis, item, navigate }: { file: File; analysis: Analysis; item?: Item; navigate(location: Location): void }) {
  const [pinned, setPinned] = useState<Item>();
  const target = pinned ?? item;
  const refs = useQuery({ queryKey: ["file-address-refs", file.id, target?.id], queryFn: () => analysis.references(target!, "functions"), enabled: target?.address !== undefined, staleTime: Infinity });
  return <div aria-label="Cross references" className="flex h-full min-h-0 flex-col">
    <div className="flex h-8 shrink-0 items-center gap-2 border-b pl-3 pr-1 text-[11px]"><span className="font-medium">Xrefs</span>{target && <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground" title={target.name}>{target.name}</span>}{target?.address !== undefined && <span className="shrink-0 font-mono text-muted-foreground">{address(target.address)}</span>}<span className="tabular-nums text-muted-foreground">{refs.data?.length ?? (refs.isLoading ? "…" : 0)}</span><Button size="icon-xs" variant="ghost" disabled={!target} aria-label={pinned ? "Unpin xrefs" : "Pin xrefs"} title={pinned ? "Follow selection" : "Keep these xrefs while navigating"} aria-pressed={!!pinned} onClick={() => setPinned(pinned ? undefined : target)}><Pin className={`size-3 ${pinned ? "fill-current" : ""}`} /></Button></div>
    {refs.error ? <p role="alert" className="p-3 text-xs text-destructive">{refs.error.message}</p> : refs.isLoading ? <div className="flex min-h-0 flex-1 items-center justify-center"><Loader2 className="size-4 animate-spin text-muted-foreground" /></div> : <Listing details items={refs.data ?? []} onSelect={(ref) => navigate({ section: "functions", item: ref.id, mode: "disassembly" })} />}
  </div>;
}

function Info({ file, embedded, info, navigate }: { file?: File; embedded?: boolean; info: Record<string, unknown>; navigate(location: Location): void }) {
  const labels: Record<string, string> = { format: "Format", version: "Bytecode version", sourceHash: "Source hash", fileLength: "Bytecode size", globalCodeIndex: "Entry function", functionCount: "Functions", stringCount: "Strings", identifierCount: "Identifiers", overflowStringCount: "Overflow strings", regExpCount: "Regular expressions", cjsModuleCount: "CommonJS modules", hasAsync: "Async functions", staticBuiltins: "Static builtins" };
  const value = (key: string, entry: unknown) => key === "fileLength" && typeof entry === "number" ? formatSize(entry) : typeof entry === "boolean" ? entry ? "Yes" : "No" : typeof entry === "number" ? entry.toLocaleString() : typeof entry === "object" ? JSON.stringify(entry, null, 2) : String(entry);
  return <section className="p-4"><h2 className="mb-4 text-sm font-medium">Overview</h2><dl className="grid max-w-3xl grid-cols-[max-content_minmax(0,1fr)] gap-x-8 gap-y-2 text-xs">{file && <><div className="contents"><dt className="text-muted-foreground">File</dt><dd className="break-all font-mono">{file.name}</dd></div><div className="contents"><dt className="text-muted-foreground">Size</dt><dd>{formatSize(file.data.byteLength)}</dd></div>{file.source.session && <div className="contents"><dt className="text-muted-foreground">Source</dt><dd>{file.source.session.label}</dd></div>}{file.source.path && <div className="contents"><dt className="text-muted-foreground">Path</dt><dd className="break-all font-mono">{file.source.path}</dd></div>}{file.source.parent && <div className="contents"><dt className="text-muted-foreground">Container</dt><dd><Link target={embedded ? "_blank" : undefined} rel="noopener" className="underline" to={`/files/${file.source.parent}`}>Open container</Link></dd></div>}</>}{Object.entries(info).filter(([, entry]) => entry !== undefined && entry !== null && entry !== "").map(([name, entry]) => <div key={name} className="contents"><dt className="text-muted-foreground">{labels[name] ?? name.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, (c) => c.toUpperCase())}</dt><dd className="whitespace-pre-wrap break-all font-mono">{name === "globalCodeIndex" && typeof entry === "number" ? <button type="button" className="underline decoration-muted-foreground/50 underline-offset-2 hover:text-primary" onClick={() => navigate({ section: "functions", item: String(entry) })}>#{entry}</button> : value(name, entry)}</dd></div>)}</dl></section>;
}

function Detail({ file, analysis, item, location, navigate, extract, busy, toolbar, options, configure, rename, minimap }: { options: State; configure(patch: Partial<State>): void; rename(item: Item, name: string): Promise<void>; toolbar: HTMLElement | null; file: File; analysis: Analysis; item: Item; location: Location; navigate(location: Location): void; extract(item: Item): Promise<void>; busy: boolean; minimap(viewport: { start: number; end: number } | undefined): void }) {
  const { t } = useTranslation();
  const [usesOpen, setUsesOpen] = useState(false);
  const [renameOpen, setRenameOpen] = useState(false);
  const [addresses, setAddresses] = useState(true);
  const [runtime] = useState(() => crypto.randomUUID());
  const mode = location.mode ?? "disassembly";
  const finding = location.section === "findings" ? item as Finding : undefined;
  const referenceItem = finding ? analysis.lists.strings?.find((value) => value.id === finding.source.item) ?? item : item;
  const binary = location.section === "functions" && mode === "disassembly" && !!analysis.native;
  const code = useQuery({ queryKey: ["file-code", file.id, runtime, item.id, mode, options.bytes], queryFn: ({ signal }) => mode === "decompiled" && analysis.decompile ? analysis.decompile(item, signal) : analysis.disassemble(item, { bytes: options.bytes }), enabled: location.section === "functions" && mode !== "graph" && !binary, gcTime: 0, staleTime: Infinity });
  const graph = useQuery({ queryKey: ["file-graph", file.id, runtime, item.id], queryFn: () => analysis.graph!(item), enabled: location.section === "functions" && mode === "graph" && !!analysis.graph, gcTime: 0, staleTime: Infinity });
  const edges = useMemo(() => graph.data?.edges.map((edge) => ({ ...edge, type: edge.type ?? "unconditional" })) ?? [], [graph.data]);
  const refs = useQuery({ queryKey: ["file-refs", file.id, runtime, location.section, item.id], queryFn: () => analysis.references(referenceItem, finding ? "strings" : location.section), enabled: ["strings", "findings"].includes(location.section), gcTime: 0, staleTime: Infinity });
  const codeText = useMemo(() => plain(code.data ?? ""), [code.data]);
  const text = location.section === "functions" ? codeText : location.section === "strings" ? item.name : finding ? finding.value : analysis.flutter ? JSON.stringify(location.section === "types" ? analysis.flutter.classes.find((entry) => String(entry.ref) === item.id) : location.section === "xrefs" ? analysis.flutter.xrefs[Number(item.id)] : analysis.flutter.sbom.components?.[Number(item.id)], null, 2) ?? item.name : item.detail ?? item.name;
  const references = <div className="flex shrink-0 flex-col border-t" style={{ height: 34 + Math.min(refs.data?.length ?? 0, 7) * 30 + (refs.error ? 32 : 0) }}><div className="px-3 py-2 text-[11px] text-muted-foreground">{t("file_references")} / {refs.data?.length ?? "…"}</div>{refs.error && <p role="alert" className="px-3 pb-2 text-xs text-destructive">{refs.error.message}</p>}{!!refs.data?.length && <Listing items={refs.data} onSelect={(ref) => navigate({ section: "functions", item: ref.id })} />}</div>;
  const graphView = graph.isLoading ? <Loader2 className="m-4 size-4 animate-spin" /> : graph.error ? <p role="alert" className="p-4 text-xs text-destructive">{graph.error.message}</p> : graph.data ? <CFGView nodes={graph.data.nodes} edges={edges} fnName={item.name} /> : <p className="p-4 text-xs">{t("no_results")}</p>;
  const codeView = code.isLoading ? <Loader2 className="m-4 size-4 animate-spin" /> : code.error ? <p role="alert" className="p-4 text-xs text-destructive">{code.error.message}</p> : mode === "disassembly" && analysis.hermes ? <HermesDisasm raw={text} strings={analysis.hermes.strings} functions={analysis.hermes.functions} showAddresses={addresses} onFuncClick={(id) => navigate({ section: "functions", item: String(id) })} /> : <Code text={text} language={mode === "decompiled" ? analysis.language ?? "c" : "assembly"} />;
  return <div className="flex h-full min-h-0 flex-col">
    {renameOpen && <RenameDialog open onOpenChange={setRenameOpen} currentName={item.name} address={address(item.address ?? 0)} onRename={(name) => void rename(item, name)} />}
    {toolbar && createPortal(<div className="flex items-center gap-1 text-xs">
      {location.section === "functions" ? <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-xs" variant="ghost" aria-label="Open function view" title="Open function view" />}><PanelsTopLeft className="size-3.5" /></DropdownMenuTrigger><DropdownMenuContent align="end">{(["disassembly", ...(analysis.decompile ? ["decompiled"] : []), ...(analysis.graph ? ["graph"] : [])] as Mode[]).map((value) => <DropdownMenuItem key={value} aria-current={mode === value ? "true" : undefined} onClick={() => navigate({ ...location, mode: value })}>{t(`file_mode_${value}`)}</DropdownMenuItem>)}</DropdownMenuContent></DropdownMenu> : <span className="max-w-40 truncate font-mono text-muted-foreground" title={item.name}>{location.section === "strings" ? `#${item.id}` : finding ? `#${finding.source.item}` : item.name}</span>}
      {location.section === "strings" && item.detail && <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">{item.detail}</span>}
      {analysis.native && location.section === "functions" && <>
        <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-xs" variant="ghost" aria-label="Disassembly options" title="Disassembly options" />}><List className="size-3.5" /></DropdownMenuTrigger><DropdownMenuContent>
          <DropdownMenuCheckboxItem checked={!!options.bytes} onCheckedChange={(bytes) => configure({ bytes })}>Opcode bytes</DropdownMenuCheckboxItem>
        </DropdownMenuContent></DropdownMenu>
      </>}
      {analysis.hermes && location.section === "functions" && mode === "disassembly" && <Button variant="ghost" size="icon-xs" title="Instruction addresses" aria-label="Instruction addresses" aria-pressed={addresses} onClick={() => setAddresses((value) => !value)}><List className="size-3.5" /></Button>}
      <DropdownMenu><DropdownMenuTrigger render={<Button size="icon-xs" variant="ghost" aria-label="Document actions" title="Document actions" />}><Ellipsis className="size-3.5" /></DropdownMenuTrigger><DropdownMenuContent align="end">
        {analysis.native && location.section === "functions" && <DropdownMenuItem onClick={() => setRenameOpen(true)}><Pencil className="size-4" />Rename function</DropdownMenuItem>}
        {!binary && !(mode === "graph" && location.section === "functions") && <><DropdownMenuItem onClick={() => void navigator.clipboard.writeText(text).catch((error) => toast.error(String(error)))}><Copy className="size-4" />{t("copy")}</DropdownMenuItem><DropdownMenuItem onClick={() => download(text, `${file.name}-${item.id}.txt`)}><Download className="size-4" />{t("file_export")}</DropdownMenuItem></>}
      </DropdownMenuContent></DropdownMenu>
    </div>, toolbar)}
    <div className="relative min-h-0 flex-1">
    {binary ? <BinaryDisassembly analysis={analysis} fileId={file.id} functions={analysis.lists.functions ?? []} selected={item} bytes={!!options.bytes} onSelect={(next) => navigate({ section: "functions", item: next.id, mode: "disassembly" })} onViewport={minimap} /> : <div className="h-full overflow-auto">
      {finding && <div className="space-y-2 border-b p-3 text-xs"><span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">{finding.category} / candidate</span><p>{finding.reason}</p><Button size="sm" variant="ghost" onClick={() => navigate(finding.source)}>Source string #{finding.source.item}</Button></div>}
      {analysis.flutter && ["types", "components", "xrefs"].includes(location.section) ? <FlutterDetail data={analysis.flutter} section={location.section} id={item.id} navigate={navigate} /> : location.section === "contents" ? <div className="flex items-center gap-4 p-4"><span className="text-xs text-muted-foreground">{item.detail}</span><Button disabled={busy} size="sm" variant="outline" onClick={() => void extract(item)}>{t("open")}</Button></div> : location.section === "functions" ? mode === "graph" ? graphView : codeView : <pre className="whitespace-pre-wrap break-all p-4 font-mono text-xs leading-5">{text || '""'}</pre>}
      {(location.section === "strings" || finding) && <>{references}<RuntimeEvidence file={file} value={text} location={location} /></>}
      {!analysis.flutter && item.members?.map((member) => <button type="button" key={member.id} className="block w-full px-4 py-1 text-left font-mono text-xs hover:bg-accent" onClick={() => navigate({ section: "functions", item: member.id })}>{member.name}</button>)}
    </div>}
    </div>
    {location.section === "functions" && analysis.uses && <details open={usesOpen} onToggle={(event) => setUsesOpen(event.currentTarget.open)} className="shrink-0 border-t text-xs"><summary className="cursor-pointer px-3 py-2 text-muted-foreground">Uses / {analysis.uses(item).length}</summary>{usesOpen && <div className="max-h-48 overflow-auto">{analysis.uses(item).map((link) => <button key={`${link.section}:${link.item.id}`} type="button" className="flex w-full min-w-0 items-center gap-3 px-3 py-1 text-left hover:bg-accent" onClick={() => navigate({ section: link.section, item: link.item.id })}><span className="shrink-0 text-[10px] text-muted-foreground">{link.section === "strings" ? link.item.detail : "function"} #{link.item.id}</span><span className="truncate font-mono">{link.item.name}</span></button>)}</div>}</details>}
  </div>;
}
