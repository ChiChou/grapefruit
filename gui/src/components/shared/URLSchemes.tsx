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
import { URLBuilder, type Draft } from "./URLBuilder";

export interface Scheme {
  id: string;
  scheme: string;
  name: string;
  role?: string;
  url: string;
  fields: { label: string; value: string }[];
}

function URLSchemeView({ entries, source, send, protocols }: {
  entries: Scheme[];
  protocols: string[];
  source: ReactNode;
  send(url: string): Promise<unknown>;
}) {
  const { t } = useTranslation();
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const [pending, setPending] = useState(false);
  const sending = useRef(false);
  const [attempts, setAttempts] = useState<{ url: string; error?: string }[]>([]);
  const selected = entries[0];
  const id = selected?.id ?? "custom";
  const initial = selected?.url ?? "";
  const draft = drafts[id] ?? { url: initial };
  const edit = (patch: Partial<Draft>) => setDrafts((old) => ({ ...old, [id]: { ...(old[id] ?? { url: initial }), ...patch } }));

  async function submit(url: string) {
    if (sending.current || !url.trim()) return;
    sending.current = true;
    setPending(true);
    const value = url.trim();
    let failure: string | undefined;
    try { await send(value); }
    catch (error) { failure = String(error); }
    finally {
      setAttempts((old) => [{ url: value, error: failure }, ...old].slice(0, 30));
      sending.current = false;
      setPending(false);
    }
  }

  return <div className="@container h-full min-h-0 overflow-auto">
    <div className="mx-auto grid w-full max-w-7xl items-start @[1100px]:grid-cols-[minmax(0,1fr)_20rem]">
      <div className="min-w-0">
        <div className="flex h-10 items-center justify-between gap-3 border-b px-4"><h2 className="truncate font-mono text-xs">{selected ? `${selected.scheme}://` : t("urls_custom")}</h2>{source}</div>
        <div className="space-y-4 border-b p-4">
          {selected && selected.fields.length > 0 && <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-2 text-xs">
            {selected.fields.map((field) => <div key={field.label} className="contents"><dt className="text-muted-foreground">{field.label}</dt><dd className="whitespace-pre-wrap break-all font-mono select-text">{field.value || "—"}</dd></div>)}
          </dl>}
          <URLBuilder key={id} value={draft} initial={initial} schemes={protocols} pending={pending} change={edit} send={(url) => void submit(url)} />
        </div>
      </div>
      <aside aria-label={t("urls_recent")} className="min-w-0 @[1100px]:min-h-full @[1100px]:border-l">
        <div className="flex h-10 items-center justify-between border-b px-4 text-xs text-muted-foreground"><span>{t("urls_recent")}</span><Button size="xs" variant="ghost" disabled={!attempts.length} onClick={() => setAttempts([])}>{t("clear")}</Button></div>
        <div aria-live="polite">
          {!attempts.length ? <p className="px-4 py-3 text-xs text-muted-foreground">{t("urls_no_requests")}</p> : attempts.map((attempt, index) => <div key={index} className="border-b border-border/50 px-4 py-2 text-xs">
            <div className="flex items-start justify-between gap-4"><button type="button" className="min-w-0 break-all text-left font-mono hover:underline" onClick={() => edit({ url: attempt.url, mode: "url" })}>{attempt.url}</button><span className={attempt.error ? "shrink-0 text-destructive" : "shrink-0 text-muted-foreground"}>{t(attempt.error ? "error" : "urls_dispatched")}</span></div>
            {attempt.error && <p className="mt-1 break-all text-destructive">{attempt.error}</p>}
          </div>)}
        </div>
      </aside>
    </div>
  </div>;
}


export function URLSchemes({ entries, loading, error }: { entries: Scheme[]; loading: boolean; error: Error | null }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const [search, setSearch] = useState("");
  const list = useRef<HTMLDivElement>(null);
  const query = search.trim().toLowerCase();
  const filtered = entries.filter((entry) => [entry.scheme, entry.name, entry.role ?? "", ...entry.fields.map((field) => field.value)].some((value) => value.toLowerCase().includes(query)));
  const keys = useList(list, { count: filtered.length });
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex h-10 shrink-0 items-center gap-2 border-b px-2"><div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label={t("urls_search")} placeholder={t("urls_search")} value={search} onChange={(e) => setSearch(e.target.value)} className="h-7 pl-7 text-xs" /></div><span className="text-[11px] text-muted-foreground">{filtered.length}/{entries.length}</span></div>
    {error && <p role="alert" className="p-3 text-xs text-destructive">{error.message}</p>}
    <div ref={list} {...keys} className="min-h-0 flex-1 overflow-auto">
      {loading ? <LoadingRows /> : filtered.map((entry, index) => <button key={entry.id} type="button" data-nav-index={index} aria-label={`${entry.scheme}:// ${entry.name}`} onClick={() => openFilePanel({ id: `url:${entry.id}`, component: "urlScheme", title: `${entry.scheme}://`, params: { entry, protocols: [...new Set(entries.map((item) => item.scheme))] } })} className="flex min-h-12 w-full items-center gap-3 border-b border-border/40 px-3 py-2 text-left text-xs hover:bg-muted/50 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"><span className="min-w-0 flex-1"><span className="block truncate font-mono" title={`${entry.scheme}://`}>{entry.scheme}://</span>{entry.name && <span className="mt-1 block truncate text-[11px] text-muted-foreground" title={entry.name}>{entry.name}</span>}</span>{entry.role && <span className="max-w-20 shrink-0 truncate text-[10px] text-muted-foreground" title={entry.role}>{entry.role}</span>}</button>)}
      {!loading && !filtered.length && <p className="p-3 text-xs text-muted-foreground">{t(query ? "no_results" : "no_url_schemes")}</p>}
    </div>
  </div>;
}

export function URLDocument({ params }: ViewProps<{ entry: Scheme; protocols: string[] }>) {
  const { t } = useTranslation();
  const { fruity, droid, platform } = useSession();
  const { openSingletonPanel } = useDock();
  const android = platform === "droid";
  const source = android ? "AndroidManifest.xml" : "Info.plist";
  return <URLSchemeView entries={[params.entry]} protocols={params.protocols}
    source={<Button size="xs" variant="ghost" onClick={() => openSingletonPanel({ id: android ? "droid_manifest_tab" : "info_plist_tab", component: android ? "droidManifest" : "infoPlist", title: source })}>{source}<ArrowUpRight /></Button>}
    send={async (url) => { if (android) { if (!droid) throw new Error(t("disconnected")); await droid.activities.start({ action: "android.intent.action.VIEW", data: url }); } else { if (!fruity) throw new Error(t("disconnected")); await fruity.url.open(url); } }} />;
}
