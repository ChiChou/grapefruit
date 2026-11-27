import { Loading } from "@/components/shared/Loading";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Download, Copy, Check, ChevronsDownUp, ChevronsUpDown, Search } from "lucide-react";
import Editor from "@/components/shared/CodeEditor";
import { useTheme } from "@/components/providers/ThemeProvider";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { parse } from "@/lib/plist";
import { detects, inspect } from "@/lib/keyed-archive";
import { model as coreData } from "@/lib/core-data";
import { CoreDataView } from "./CoreDataView";
import { ArchiveView } from "./ArchiveView";
import PlistTreeView, { type PlistValue } from "./PlistTreeView";

export type { PlistValue };

export interface PlistViewParams {
  xml: string;
  value: PlistValue;
  filename?: string;
  requireArchive?: boolean;
}

export function PlistView({ xml, value, filename = "Info.plist", requireArchive = false }: PlistViewParams) {
  const { t } = useTranslation();
  const { theme } = useTheme();
  const [copied, setCopied] = useState(false);
  const [fold, setFold] = useState({ open: false, revision: 0 });
  const archive = useMemo(() => {
    if (!requireArchive && !detects(value) && !xml.includes("NSKeyedArchiver")) return null;
    try {
      const input = xml ? parse(xml) : value;
      return detects(input) ? { data: inspect(input) } : requireArchive ? { error: "This plist is not an NSKeyedArchiver archive." } : null;
    } catch (error) { return { error: String(error) }; }
  }, [value, xml, requireArchive]);
  const model = useMemo(() => archive?.data ? coreData(archive.data) : null, [archive]);
  const [focus, setFocus] = useState<{ id: number; revision: number }>();
  const [mode, setMode] = useState(() => model ? "model" : archive ? "archive" : "tree");
  const [search, setSearch] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const editorTheme = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches) ? "vs-dark" : "light";
  const download = () => {
    const url = URL.createObjectURL(new Blob([xml], { type: "application/xml" }));
    const link = document.createElement("a");
    link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(xml);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (error) { toast.error(String(error)); }
  };
  return <Tabs value={mode} onValueChange={setMode} className="flex h-full min-h-0 flex-col gap-0" onKeyDown={(event) => {
    if (mode === "tree" && (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "f") {
      event.preventDefault(); event.stopPropagation(); input.current?.focus(); input.current?.select();
    }
  }}>
    <div role="toolbar" aria-label={`${filename} controls`} className="flex min-h-9 shrink-0 flex-wrap items-center gap-2 border-b px-2">
      <TabsList variant="line" className="h-9 shrink-0">{model && <TabsTrigger value="model">Model</TabsTrigger>}{archive && <TabsTrigger value="archive">Archive</TabsTrigger>}<TabsTrigger value="tree">{t("tree")}</TabsTrigger><TabsTrigger value="text">{t("text")}</TabsTrigger></TabsList>
      {mode === "tree" && <div className="relative min-w-36 max-w-md flex-1 py-1"><Search className="pointer-events-none absolute left-2 top-3 size-3.5 text-muted-foreground" /><Input ref={input} data-search aria-label="Filter keys or values" placeholder="Filter keys or values" value={search} onChange={(event) => setSearch(event.target.value)} onKeyDown={(event) => { if (event.key === "Escape") { event.stopPropagation(); setSearch(""); } }} className="h-7 pl-7 text-xs" /></div>}
      <div className="ml-auto flex shrink-0 items-center gap-1">
        {mode === "tree" && <>
          <Button variant="ghost" size="icon-xs" aria-label={t("expand_all")} title={`${t("expand_all")} (Ctrl/⌘+Alt+→)`} disabled={!!search.trim()} onClick={() => setFold((old) => ({ open: true, revision: old.revision + 1 }))}><ChevronsUpDown /></Button>
          <Button variant="ghost" size="icon-xs" aria-label={t("collapse_all")} title={`${t("collapse_all")} (Ctrl/⌘+Alt+←)`} disabled={!!search.trim()} onClick={() => setFold((old) => ({ open: false, revision: old.revision + 1 }))}><ChevronsDownUp /></Button>
        </>}
        <Button variant="ghost" size="icon-xs" aria-label={t("copy")} title={t("copy")} onClick={() => void copy()} disabled={!xml}>{copied ? <Check className="text-emerald-500" /> : <Copy />}</Button>
        <Button variant="ghost" size="icon-xs" aria-label={t("download")} title={t("download")} onClick={download} disabled={!xml}><Download /></Button>
      </div>
    </div>
    {model && <TabsContent value="model" keepMounted hidden={mode !== "model"} className="m-0 min-h-0 flex-1 overflow-hidden"><CoreDataView model={model} inspect={(id) => { setFocus((old) => ({ id, revision: (old?.revision ?? 0) + 1 })); setMode("archive"); }} /></TabsContent>}
    {archive && <TabsContent value="archive" keepMounted hidden={mode !== "archive"} className="m-0 min-h-0 flex-1 overflow-hidden">{archive.data ? <ArchiveView archive={archive.data} focus={focus} /> : <p role="alert" className="p-4 text-xs text-destructive">{archive.error}</p>}</TabsContent>}
    <TabsContent value="tree" keepMounted hidden={mode !== "tree"} className="m-0 min-h-0 flex-1 overflow-auto">
      {value !== null || xml ? <PlistTreeView data={value} expanded={fold.open} revision={fold.revision} search={search} /> : <p className="p-4 text-xs text-muted-foreground">{t("no_content")}</p>}
    </TabsContent>
    <TabsContent value="text" keepMounted hidden={mode !== "text"} className="m-0 min-h-0 flex-1 overflow-hidden">
      {xml ? <Editor loading={<Loading className="h-full" />} height="100%" language="xml" value={xml} theme={editorTheme}
        options={{ ariaLabel: filename, readOnly: true, minimap: { enabled: false }, scrollBeyondLastLine: false, wordWrap: "on", fontSize: 12, lineNumbers: "on", folding: true, automaticLayout: true, padding: { top: 12, bottom: 12 } }} />
        : <p className="p-4 text-xs text-muted-foreground">{t("no_content")}</p>}
    </TabsContent>
  </Tabs>;
}
