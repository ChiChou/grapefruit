import { LoadingRows } from "@/components/shared/Loading";
import type { ViewProps } from "@/lib/workspace";
import { useDock } from "@/context/DockContext";
import { useSession } from "@/context/SessionContext";
import { useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ArrowUpRight, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useList } from "@/lib/use-list";
import { URLBuilder } from "./URLBuilder";
import { useURLDraft } from "@/context/URLContext";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";

export interface Scheme {
  id: string;
  scheme: string;
  name: string;
  role?: string;
  url: string;
  fields: { label: string; value: string }[];
}

function URLSchemeView({ entries, source, send, protocols, compact = false, expand }: {
  entries: Scheme[];
  protocols: string[];
  source: ReactNode;
  compact?: boolean;
  expand?: () => void;
  send(url: string): Promise<unknown>;
}) {
  const { t } = useTranslation();
  const selected = entries[0];
  const id = selected?.id ?? "custom";
  const initial = selected?.url ?? "";
  const { draft, pending, attempts, edit, clear, submit } = useURLDraft(id, initial);
  const fields = selected && selected.fields.length > 0 && <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 text-xs">
    {selected.fields.map((field) => <div key={field.label} className="contents"><dt className="text-muted-foreground">{field.label}</dt><dd className="min-w-0 whitespace-pre-wrap break-all font-mono select-text">{field.value || "—"}</dd></div>)}
  </dl>;

  const builder = <URLBuilder key={id} compact={compact} expand={compact ? expand : undefined} value={draft} initial={initial} schemes={protocols} pending={pending} change={edit} send={(url) => void submit(url, send)} />;
  const details = (fields || source) && <details className="border-b p-3 text-xs"><summary className="cursor-pointer text-muted-foreground">{t("details")}</summary><div className="space-y-2 pt-2">{fields}{source}</div></details>;
  const history = <aside aria-label={t("urls_recent")} className={compact ? "min-w-0 border-t" : "flex min-h-0 min-w-0 flex-col overflow-hidden border-t @[700px]:border-t-0 @[700px]:border-l"}>
    <div className="flex h-9 shrink-0 items-center justify-between border-b px-3 text-xs text-muted-foreground"><span>{t("urls_recent")}</span><Button size="xs" variant="ghost" disabled={!attempts.length} onClick={clear}>{t("clear")}</Button></div>
    <div className="min-h-0 flex-1 overflow-auto">
      {!compact && details}
      <div aria-live="polite">
        {!attempts.length ? <p className="px-3 py-3 text-xs text-muted-foreground">{t("urls_no_requests")}</p> : attempts.map((attempt, index) => <div key={index} className="border-b border-border/50 px-3 py-2 text-xs">
          <div className="flex items-start justify-between gap-3"><button type="button" className="min-w-0 break-all text-left font-mono hover:underline" onClick={() => edit({ url: attempt.url, mode: "url" })}>{attempt.url}</button><span className={attempt.error ? "shrink-0 text-destructive" : "shrink-0 text-muted-foreground"}>{t(attempt.error ? "error" : "urls_dispatched")}</span></div>
          {attempt.error && <p className="mt-1 break-all text-destructive">{attempt.error}</p>}
        </div>)}
      </div>
    </div>
  </aside>;

  if (compact) return <div className="h-full min-h-0 overflow-auto">
    <div className="p-2">{builder}</div>
    {details}
    {attempts.length > 0 && history}
  </div>;
  return <div className="@container h-full min-h-0 overflow-hidden">
    <div className="grid h-full min-h-0 grid-rows-[minmax(0,1fr)_180px] @[700px]:grid-cols-[minmax(0,1fr)_260px] @[700px]:grid-rows-1">
      <div className="min-h-0 min-w-0">{builder}</div>
      {history}
    </div>
  </div>;
}


export function URLSchemes({ entries, loading, error }: { entries: Scheme[]; loading: boolean; error: Error | null }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const [search, setSearch] = useState("");
  const [selectedId, select] = useState<string | null>(null);
  const selected = entries.find((entry) => entry.id === selectedId);
  const protocols = [...new Set(entries.map((entry) => entry.scheme))];
  const list = useRef<HTMLDivElement>(null);
  const query = search.trim().toLowerCase();
  const filtered = entries.filter((entry) => [entry.scheme, entry.name, entry.role ?? "", ...entry.fields.map((field) => field.value)].some((value) => value.toLowerCase().includes(query)));
  const keys = useList(list, { count: filtered.length });
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex h-10 shrink-0 items-center gap-2 border-b px-2"><div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label={t("urls_search")} placeholder={t("urls_search")} value={search} onChange={(e) => setSearch(e.target.value)} className="h-7 pl-7 text-xs" /></div></div>
    {error && <p role="alert" className="p-3 text-xs text-destructive">{error.message}</p>}
    <div className="min-h-0 flex-1">
    <ResizablePanelGroup orientation="vertical" autoSaveId="url-schemes-split">
    <ResizablePanel id="schemes" defaultSize="50%" minSize="100px">
    <div ref={list} {...keys} className="h-full min-h-0 overflow-auto">
      {loading ? <LoadingRows /> : filtered.map((entry, index) => <button key={entry.id} type="button" data-nav-index={index} aria-label={`${entry.scheme}:// ${entry.name}`} aria-pressed={selectedId === entry.id} onClick={() => select(entry.id)} className="flex min-h-12 w-full items-center gap-3 border-b border-border/40 px-3 py-2 text-left text-xs aria-pressed:bg-muted hover:bg-muted/50 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"><span className="min-w-0 flex-1"><span className="block truncate font-mono" title={`${entry.scheme}://`}>{entry.scheme}://</span>{entry.name && <span className="mt-1 block truncate text-[11px] text-muted-foreground" title={entry.name}>{entry.name}</span>}</span>{entry.role && <span className="max-w-20 shrink-0 truncate text-[10px] text-muted-foreground" title={entry.role}>{entry.role}</span>}</button>)}
      {!loading && !filtered.length && <p className="p-3 text-xs text-muted-foreground">{t(query ? "no_results" : "no_url_schemes")}</p>}
    </div>
    </ResizablePanel>
    {selected && <>
    <ResizableHandle aria-label={t("urls_resize")} withHandle />
    <ResizablePanel id="editor" defaultSize="50%" minSize="220px">
      <URLDocument compact params={{ entry: selected, protocols }} expand={() => openFilePanel({ id: `url:${selected.id}`, component: "urlScheme", title: `${selected.scheme}://`, params: { entry: selected, protocols } })} />
    </ResizablePanel>
    </>}
    </ResizablePanelGroup>
    </div>
  </div>;
}

export function URLDocument({ params, compact = false, expand }: ViewProps<{ entry: Scheme; protocols: string[] }> & { compact?: boolean; expand?: () => void }) {
  const { t } = useTranslation();
  const { fruity, droid, platform } = useSession();
  const { openSingletonPanel } = useDock();
  const android = platform === "droid";
  return <URLSchemeView entries={[params.entry]} protocols={params.protocols} compact={compact} expand={expand}
    source={android && <Button size="xs" variant="ghost" onClick={() => openSingletonPanel({ id: "droid_manifest_tab", component: "droidManifest", title: "AndroidManifest.xml" })}>AndroidManifest.xml<ArrowUpRight /></Button>}
    send={async (url) => { if (android) { if (!droid) throw new Error(t("disconnected")); await droid.activities.start({ action: "android.intent.action.VIEW", data: url }); } else { if (!fruity) throw new Error(t("disconnected")); await fruity.url.open(url); } }} />;
}
