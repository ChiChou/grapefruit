import { LoadingRows } from "@/components/shared/Loading";
import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { useTranslation } from "react-i18next";
import { Trash2, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { AlertDialog, AlertDialogContent, AlertDialogTitle, AlertDialogDescription, AlertDialogFooter, AlertDialogCancel, AlertDialogAction } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import * as store from "@/lib/analysis/store";
import type { Kind } from "@/lib/analysis/types";
import { useTitle } from "../layout/Shell";
import { formatSize } from "@/lib/explorer";
import { useFiles } from "./data";
import { PageChrome } from "../layout/PageChrome";

const tools = [
  { kind: "hex", label: "binary_hex", hint: "binary_hex_hint" },
  { kind: "native", label: "binary_native", hint: "binary_native_hint" },
  { kind: "hermes", label: "binary_react", hint: "binary_react_hint" },
  { kind: "flutter", label: "binary_flutter", hint: "binary_flutter_hint" },
  { kind: "archive", label: "binary_archive", hint: "binary_archive_hint" },
] as const;

export function FilesPage() {
  const { t } = useTranslation();
  const { data: all = [], isLoading, error } = useFiles();
  const files = all.filter((file) => file.saved !== false);
  const [pending, setPending] = useState<{ id: string; name: string }>();
  const [deleting, setDeleting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const mode = useRef<Kind | undefined>(undefined);
  const importing = useRef(false);
  const navigate = useNavigate();
  useTitle(t("file_workspaces"));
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
  async function remove() {
    if (!pending || deleting) return;
    setDeleting(true);
    try { await store.remove(pending.id); setPending(undefined); }
    catch (error) { toast.error(String(error)); }
    finally { setDeleting(false); }
  }
  return <div className={`relative flex h-full min-h-0 flex-col overflow-auto ${dragging ? "ring-2 ring-inset ring-primary" : ""}`}
    onDragOver={(event) => { event.preventDefault(); if (event.dataTransfer.types.includes("Files")) setDragging(true); }}
    onDragLeave={(event) => { if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false); }}
    onDrop={(event) => { event.preventDefault(); setDragging(false); void add(event.dataTransfer.files); }}>
    <PageChrome status={<div className="flex items-center gap-3 px-3 text-[11px] text-muted-foreground"><span>{t("binary_count", { count: files.length })}</span>{busy && <Loader2 className="size-3 animate-spin" />}</div>} />
    <input ref={input} aria-label="Open binary" type="file" multiple className="hidden" onChange={(event) => { void add(event.target.files, mode.current); mode.current = undefined; event.target.value = ""; }} />
    <div className="mx-auto my-auto flex w-full max-w-[1040px] shrink-0 flex-col px-6 py-12 lg:px-10">
      <div className="grid min-h-0 content-start gap-8 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)] lg:gap-14">
    <aside aria-label={t("binary_tools")} className="flex min-w-0 flex-col gap-6">
      <div>
        <h2 className="mb-2 border-b pb-3 text-xs font-medium text-muted-foreground">{t("binary_tools")}</h2>
        <div className="flex flex-col">{tools.map(({ kind, label, hint }) => <button key={kind} type="button" disabled={busy} onClick={() => { mode.current = kind; input.current?.click(); }} className="-mx-3 flex items-start rounded-md px-3 py-3 text-left transition-colors hover:bg-accent/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50">
          <span className="min-w-0 flex-1"><span className="block text-sm font-medium">{t(label)}</span><span className="mt-1 block text-xs leading-relaxed text-muted-foreground">{t(hint)}</span></span>
        </button>)}</div>
      </div>
    </aside>
    <section aria-label={t("binary_recent")} className="flex min-h-0 min-w-0 flex-col">
      <header className="flex shrink-0 flex-wrap items-center gap-3 border-b pb-3">
        <h2 className="mr-auto text-xs font-medium text-muted-foreground">{t("binary_recent")}</h2>
      </header>
      <div className="min-h-0 flex-1 pt-4">
        {error && <p role="alert" className="mb-4 text-sm text-destructive">{error.message}</p>}
        {isLoading ? <LoadingRows /> : !files.length ? <div role="status" className="flex flex-col items-start gap-2 py-1 text-muted-foreground"><p className="text-sm">{t("binary_empty")}</p></div> : <Table><TableHeader><TableRow><TableHead>{t("name")}</TableHead><TableHead>{t("file_format")}</TableHead><TableHead>{t("size")}</TableHead><TableHead /></TableRow></TableHeader>
          <TableBody>{files.map((file) => <TableRow key={file.id} className="border-border/40">
            <TableCell><Link to={`/files/${file.id}`} className="break-all font-medium hover:text-primary">{file.name}</Link></TableCell>
            <TableCell className="text-xs text-muted-foreground">{t(`file_kind_${file.kind}`)}</TableCell><TableCell className="whitespace-nowrap font-mono text-xs">{formatSize(file.size)}</TableCell>
            <TableCell><Button variant="ghost" size="icon-sm" aria-label={`${t("delete")} ${file.name}`} onClick={() => setPending(file)}><Trash2 className="size-3.5" /></Button></TableCell>
          </TableRow>)}</TableBody>
        </Table>}
      </div>
    </section>
      </div>
    </div>
    <AlertDialog open={!!pending} onOpenChange={(open) => { if (!open && !deleting) setPending(undefined); }}>
      <AlertDialogContent>
        <AlertDialogTitle>{t("binary_delete_title", "Delete saved binary?")}</AlertDialogTitle>
        <AlertDialogDescription className="break-words">{t("binary_delete_hint", { defaultValue: 'Delete “{{name}}” and its saved analysis from this browser? The original file is unaffected.', name: pending?.name })}</AlertDialogDescription>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={deleting}>{t("cancel")}</AlertDialogCancel>
          <AlertDialogAction variant="destructive" disabled={deleting} onClick={() => void remove()}>{deleting && <Loader2 className="size-4 animate-spin" />}{t("delete")}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
    {dragging && <div className="pointer-events-none absolute inset-3 z-10 flex items-center justify-center rounded-xl border-2 border-dashed border-primary bg-background/95 text-sm font-medium">{t("binary_drop")}</div>}
  </div>;
}
