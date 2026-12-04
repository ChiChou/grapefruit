import { LoadingRows } from "@/components/shared/Loading";
import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { useTranslation } from "react-i18next";
import { Binary, Braces, Layers, PackageOpen, Search, Trash2, LayoutGrid, List, Upload, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import * as store from "@/lib/analysis/store";
import type { Kind } from "@/lib/analysis/types";
import { useTitle } from "../layout/Shell";
import { formatSize } from "@/lib/explorer";
import { useFiles } from "./data";
import { PageChrome } from "../layout/PageChrome";

const tools = [
  { kind: "native", label: "binary_native", hint: "binary_native_hint", icon: Binary },
  { kind: "hermes", label: "binary_react", hint: "binary_react_hint", icon: Braces },
  { kind: "flutter", label: "binary_flutter", hint: "binary_flutter_hint", icon: Layers },
  { kind: "archive", label: "binary_archive", hint: "binary_archive_hint", icon: PackageOpen },
] as const;

export function FilesPage() {
  const { t } = useTranslation();
  const { data: files = [], isLoading, error } = useFiles();
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [view, setView] = useState<"grid" | "table">(() => {
    try { return localStorage.getItem("binary-library-view") === "grid" ? "grid" : "table"; } catch { return "table"; }
  });
  const input = useRef<HTMLInputElement>(null);
  const mode = useRef<Kind | undefined>(undefined);
  const importing = useRef(false);
  const navigate = useNavigate();
  const shown = files.filter((file) => file.name.toLowerCase().includes(query.trim().toLowerCase()));
  useTitle(t("file_workspaces"));
  function layout(value: typeof view) {
    setView(value);
    try { localStorage.setItem("binary-library-view", value); } catch { /* Keep the view usable without browser storage. */ }
  }
  async function add(files: FileList | null, kind?: Kind) {
    if (!files?.length || importing.current) return;
    importing.current = true;
    setBusy(true);
    try {
      let id = "";
      for (const file of files) id = (await store.save(file.name, await file.arrayBuffer(), { type: "local" }, kind)).id;
      navigate(`/files/${id}`);
    } catch (error) { toast.error(String(error)); }
    finally { importing.current = false; setBusy(false); }
  }
  const remove = (id: string) => { void store.remove(id).catch((error) => toast.error(String(error))); };
  return <div className={`relative grid h-full min-h-0 grid-cols-[260px_minmax(0,1fr)] lg:grid-cols-[300px_minmax(0,1fr)] ${dragging ? "ring-2 ring-inset ring-primary" : ""}`}
    onDragOver={(event) => { event.preventDefault(); if (event.dataTransfer.types.includes("Files")) setDragging(true); }}
    onDragLeave={(event) => { if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false); }}
    onDrop={(event) => { event.preventDefault(); setDragging(false); void add(event.dataTransfer.files); }}>
    <PageChrome status={<div className="flex items-center gap-3 px-3 text-[11px] text-muted-foreground"><span>{t("binary_count", { count: files.length })}</span>{busy && <Loader2 className="size-3 animate-spin" />}</div>} />
    <input ref={input} aria-label="Open binary" type="file" multiple className="hidden" onChange={(event) => { void add(event.target.files, mode.current); mode.current = undefined; event.target.value = ""; }} />
    <aside aria-label={t("binary_tools")} className="flex min-h-0 flex-col overflow-auto border-r bg-sidebar/30 p-5">
      <h1 className="mb-5 text-sm font-medium">{t("binary_tools")}</h1>
      <div className="flex flex-col gap-2">{tools.map(({ kind, label, hint }) => <button key={kind} type="button" disabled={busy} onClick={() => { mode.current = kind; input.current?.click(); }} className="flex items-start rounded-md border border-transparent p-3 text-left hover:border-border hover:bg-accent/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50">
        <span className="min-w-0 flex-1"><span className="block text-sm font-medium">{t(label)}</span><span className="mt-1 block text-xs leading-relaxed text-muted-foreground">{t(hint)}</span></span>
      </button>)}</div>
      <button type="button" disabled={busy} onClick={() => { mode.current = undefined; input.current?.click(); }} className="mt-auto flex flex-col items-center gap-3 rounded-md border border-dashed p-5 text-center text-xs text-muted-foreground hover:bg-accent/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"><Upload className="size-5" />{t("binary_drop")}</button>
    </aside>
    <section aria-label={t("binary_recent")} className="flex min-h-0 min-w-0 flex-col">
      <header className="flex shrink-0 flex-wrap items-center gap-3 border-b px-5 py-4">
        <h2 className="mr-auto text-sm font-medium">{t("binary_recent")}</h2>
        <div className="relative w-56 max-w-full"><Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" /><Input data-search type="search" aria-label={t("binary_search")} placeholder={t("binary_search")} value={query} onChange={(e) => setQuery(e.target.value)} className="h-8 pl-8 text-xs" /></div>
        <div role="group" aria-label="Recent binaries layout" className="flex gap-0.5">
          <Button size="icon-sm" variant={view === "grid" ? "secondary" : "ghost"} aria-label={t("binary_grid")} title={t("binary_grid")} aria-pressed={view === "grid"} onClick={() => layout("grid")}><LayoutGrid className="size-4" /></Button>
          <Button size="icon-sm" variant={view === "table" ? "secondary" : "ghost"} aria-label={t("binary_table")} title={t("binary_table")} aria-pressed={view === "table"} onClick={() => layout("table")}><List className="size-4" /></Button>
        </div>
      </header>
      <div className="min-h-0 flex-1 overflow-auto p-5">
        {error && <p role="alert" className="mb-4 text-sm text-destructive">{error.message}</p>}
        {isLoading ? <LoadingRows /> : !shown.length ? <div role="status" className="flex min-h-60 flex-col items-center justify-center gap-2 text-center"><Binary className="mb-2 size-7 text-muted-foreground" /><p className="text-sm">{t(query ? "binary_no_matches" : "binary_empty")}</p>{!query && <p className="text-xs text-muted-foreground">{t("binary_empty_hint")}</p>}</div> : view === "table" ? <Table><TableHeader><TableRow><TableHead>{t("name")}</TableHead><TableHead>{t("file_format")}</TableHead><TableHead>{t("size")}</TableHead><TableHead>{t("binary_added")}</TableHead><TableHead /></TableRow></TableHeader>
          <TableBody>{shown.map((file) => <TableRow key={file.id} className="border-border/40">
            <TableCell><Link to={`/files/${file.id}`} className="break-all font-medium hover:text-primary">{file.name}</Link></TableCell>
            <TableCell className="text-xs text-muted-foreground">{t(`file_kind_${file.kind}`)}</TableCell><TableCell className="whitespace-nowrap font-mono text-xs">{formatSize(file.size)}</TableCell>
            <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{new Date(file.addedAt).toLocaleDateString()}</TableCell>
            <TableCell><Button variant="ghost" size="icon-sm" aria-label={`${t("delete")} ${file.name}`} onClick={() => remove(file.id)}><Trash2 className="size-3.5" /></Button></TableCell>
          </TableRow>)}</TableBody>
        </Table> : <div className="grid grid-cols-[repeat(auto-fill,minmax(210px,1fr))] gap-3">{shown.map((file) => {
          const Icon = tools.find((tool) => tool.kind === file.kind)?.icon ?? Binary;
          return <article key={file.id} className="relative rounded-md border bg-sidebar/20 hover:bg-accent/30">
            <Link to={`/files/${file.id}`} className="flex flex-col gap-3 rounded-md p-4 outline-none focus-visible:ring-2 focus-visible:ring-ring"><Icon className="size-6 text-muted-foreground" /><span className="break-all pr-5 text-sm font-medium">{file.name}</span><span className="text-xs text-muted-foreground">{t(`file_kind_${file.kind}`)} · {formatSize(file.size)}</span><time className="text-xs text-muted-foreground" dateTime={new Date(file.addedAt).toISOString()}>{new Date(file.addedAt).toLocaleDateString()}</time></Link>
            <Button className="absolute right-2 top-2" variant="ghost" size="icon-sm" aria-label={`${t("delete")} ${file.name}`} onClick={() => remove(file.id)}><Trash2 className="size-3.5" /></Button>
          </article>;
        })}</div>}
      </div>
    </section>
  </div>;
}
