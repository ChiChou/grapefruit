import { LoadingRows } from "@/components/shared/Loading";
import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { useTranslation } from "react-i18next";
import { FilePlus2, Search, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import * as store from "@/lib/analysis/store";
import { useTitle } from "../layout/Shell";
import { formatSize } from "@/lib/explorer";
import { useFiles } from "./data";

export function FilesPage() {
  const { t } = useTranslation();
  const { data: files = [], isLoading, error } = useFiles();
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  useTitle(t("file_workspaces"));
  async function add(files: FileList | null) {
    if (!files?.length) return;
    setBusy(true);
    try {
      let id = "";
      for (const file of files) id = (await store.save(file.name, await file.arrayBuffer(), { type: "local" })).id;
      navigate(`/files/${id}`);
    } catch (error) { toast.error(String(error)); }
    finally { setBusy(false); }
  }
  return <div className="flex h-full flex-col" onDragOver={(event) => event.preventDefault()} onDrop={(event) => { event.preventDefault(); void add(event.dataTransfer.files); }}>
    <header className="flex h-12 shrink-0 items-center gap-4 border-b px-4">
      <h1 className="text-sm font-medium">{t("file_workspaces")}</h1>
      <div className="relative mx-auto w-full max-w-md"><Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" /><Input data-search
              aria-label={t("search")} placeholder={t("search")} value={query} onChange={(e) => setQuery(e.target.value)} className="pl-9" /></div>
      <Button size="sm" variant="outline" disabled={busy} onClick={() => input.current?.click()}><FilePlus2 className="h-4 w-4" />{t("open")}</Button>
      <input ref={input} type="file" multiple className="hidden" onChange={(event) => { void add(event.target.files); event.target.value = ""; }} />
    </header>
    <div className="min-h-0 flex-1 overflow-auto px-4">
      {error && <p role="alert" className="py-3 text-sm text-destructive">{error.message}</p>}
      {isLoading && <LoadingRows />}
      <Table><TableHeader><TableRow><TableHead>{t("name")}</TableHead><TableHead>{t("file_format")}</TableHead><TableHead>{t("size")}</TableHead><TableHead>{t("file_source")}</TableHead><TableHead>{t("file_fetched")}</TableHead><TableHead /></TableRow></TableHeader>
        <TableBody>{files.filter((file) => `${file.name} ${file.source.path ?? ""}`.toLowerCase().includes(query.toLowerCase())).map((file) => <TableRow key={file.id} className="border-border/40">
          <TableCell><Link to={`/files/${file.id}`} className="font-medium hover:text-primary">{file.name}</Link></TableCell>
          <TableCell className="text-muted-foreground">{t(`file_kind_${file.kind}`)}</TableCell><TableCell className="font-mono text-xs">{formatSize(file.size)}</TableCell>
          <TableCell className="max-w-80 truncate text-muted-foreground" title={file.source.path}>{file.source.session?.label ?? (file.source.parent ? file.source.path : t("file_local"))}</TableCell>
          <TableCell className="text-xs text-muted-foreground">{new Date(file.addedAt).toLocaleString()}</TableCell>
          <TableCell><Button variant="ghost" size="icon-sm" aria-label={`${t("delete")} ${file.name}`} onClick={() => { void store.remove(file.id).catch((error) => toast.error(String(error))); }}><Trash2 className="h-3.5 w-3.5" /></Button></TableCell>
        </TableRow>)}</TableBody>
      </Table>
      {!isLoading && !files.length && <div className="flex justify-center py-16"><Button variant="outline" disabled={busy} onClick={() => input.current?.click()}><FilePlus2 className="h-4 w-4" />{t("open")}</Button></div>}
    </div>
  </div>;
}
