import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Eye, Filter, RefreshCw, Trash2 } from "lucide-react";
import { useFruityQuery } from "@/lib/queries";
import { useSession } from "@/context/SessionContext";
import { once } from "@/lib/javascript";
import { useList } from "@/lib/use-list";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { JSConsoleInput, JSSyntax } from "@/components/shared/JSConsoleInput";
import { JSCValue } from "@/components/shared/JSCValue";
import type { Value } from "@agent/common/console";

interface Entry { id: number; code: string; value?: Value; exception?: boolean; error?: string }
function Console({ controls, handle }: { controls: ReactNode; handle: string }) {
  const { fruity, device, bundle, pid } = useSession();
  const { data: globals } = useFruityQuery(["jscGlobals", handle], (api) => api.jsc.globals(handle), once);
  const key = `jsc-history:${device}:${bundle}:${pid}:${handle}`;
  const [history, setHistory] = useState<string[]>(() => { try { const data = JSON.parse(localStorage.getItem(key) ?? "[]"); return Array.isArray(data) ? data.filter((value) => typeof value === "string").slice(-100) : []; } catch { return []; } });
  const [position, setPosition] = useState(history.length);
  const draft = useRef("");
  const [code, setCode] = useState("");
  const [entries, setEntries] = useState<Entry[]>([]);
  const [busy, setBusy] = useState(false);
  const serial = useRef(0);
  const alive = useRef(true);
  const output = useRef<HTMLDivElement>(null);
  const keys = useList(output, { selector: "[data-console-row]" });
  const [notice, setNotice] = useState("");
  const [filter, setFilter] = useState("");
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const visible = useMemo(() => entries.filter((entry) => !filter.trim() || `${entry.code} ${entry.error ?? ""} ${entry.value?.description ?? ""}`.toLowerCase().includes(filter.trim().toLowerCase())), [entries, filter]);
  const input = useRef<{ focus(): void }>(null);
  function focusInput() { input.current?.focus(); }
  function change(value: string) { setCode(value); draft.current = value; setPosition(history.length); }
  function recall(direction: -1 | 1, source: string) {
    if (position === history.length) draft.current = source;
    const next = Math.max(0, Math.min(history.length, position + direction));
    setPosition(next); setCode(next === history.length ? draft.current : history[next]);
  }
  async function run(expression = code) {
    if (!fruity || busy || !expression.trim()) return;
    setBusy(true); const id = ++serial.current;
    const next = [...history.filter((value) => value !== expression), expression].slice(-100);
    setHistory(next); setPosition(next.length); draft.current = ""; setCode("");
    try { localStorage.setItem(key, JSON.stringify(next)); } catch { setNotice("Command history could not be saved locally."); }
    setEntries((rows) => [...rows, { id, code: expression }].slice(-100));
    try { const response = await fruity.jsc.evaluate(handle, expression); if (alive.current) setEntries((rows) => rows.map((row) => row.id === id ? { ...row, ...response } : row)); }
    catch (error) { if (alive.current) setEntries((rows) => rows.map((row) => row.id === id ? { ...row, error: String(error) } : row)); }
    finally { if (alive.current) { setBusy(false); requestAnimationFrame(() => { output.current?.scrollTo({ top: output.current.scrollHeight }); focusInput(); }); } }
  }
  const clear = () => { void fruity?.jsc.clearValues(handle).catch((error) => setNotice(`Could not release values: ${String(error)}`)); setEntries([]); };
  return <div className="flex h-full min-h-0 min-w-0 flex-col">
    <div role="toolbar" aria-label="JavaScript console controls" className="flex min-h-9 shrink-0 items-center gap-1 border-b px-2 py-1"><Button size="icon-sm" variant="ghost" aria-label="Clear console" title="Clear console and release values (⌘/Ctrl+K)" disabled={busy} onClick={clear}><Trash2 /></Button>{controls}<Button size="icon-sm" variant="ghost" aria-label="Inspect global scope" title="Inspect global scope" disabled={busy} onClick={() => void run("globalThis")}><Eye /></Button><span aria-hidden="true" className="mx-1 h-5 border-l" /><div className="relative min-w-28 max-w-xl flex-1"><Filter className="absolute left-2 top-1.5 size-3.5 text-muted-foreground" /><Input aria-label="Filter console" placeholder="Filter" value={filter} onChange={(event) => setFilter(event.target.value)} className="h-7 w-full pl-7 text-xs" /></div><span className="px-2 text-[11px] tabular-nums text-muted-foreground">{visible.length}</span></div>
    <div ref={output} {...keys} aria-label="Console output" className="min-h-0 flex-1 overflow-auto">
      {visible.map((entry) => <section key={entry.id} aria-label={`Evaluation ${entry.id}`} className="border-b border-border/70 py-1"><div className="grid grid-cols-[1.25rem_minmax(0,1fr)] px-2"><span aria-hidden="true" className="text-base leading-5 text-blue-600 dark:text-blue-400">›</span><pre className="whitespace-pre-wrap break-words font-mono text-xs leading-5"><JSSyntax code={entry.code} /></pre></div><div className="pl-5 pr-2">{entry.error ? <p role="alert" className="py-0.5 text-xs text-destructive">{entry.error}</p> : entry.value ? <><span className={entry.exception ? "text-xs text-destructive" : "sr-only"}>{entry.exception ? "Uncaught exception" : "Result"}</span><JSCValue context={handle} name={`Result ${entry.id}`} value={entry.value} showName={false} /></> : <p className="py-0.5 text-xs text-muted-foreground">Evaluating…</p>}</div></section>)}
    </div>
    {notice && <p role="status" className="px-3 py-1 text-xs">{notice}</p>}
    <JSConsoleInput globals={globals} ref={input} ariaLabel="JSContext REPL input" placeholder="Evaluate in selected JSContext" disabled={busy} clear={clear} history={recall} run={(source) => void run(source)} setValue={change} value={code} />
  </div>;
}

export function FruityJSCTab() {
  const { fruity } = useSession();
  const [inspecting, setInspecting] = useState(false);
  const [inspectorError, setInspectorError] = useState("");
  const query = useFruityQuery(["jsc"], (api) => api.jsc.list());
  const [handle, setHandle] = useState<string>();
  const selected = query.data?.find((entry) => entry.handle === handle);
  useEffect(() => {
    if (query.data?.length && !query.data.some((entry) => entry.handle === handle)) setHandle(query.data[0].handle);
  }, [handle, query.data]);
  async function toggleInspector() {
    if (!fruity || !selected || inspecting) return;
    setInspecting(true); setInspectorError("");
    try { await fruity.jsc.setInspectable(selected.handle, !selected.inspectable); await query.refetch(); }
    catch (error) { setInspectorError(String(error)); }
    finally { setInspecting(false); }
  }
  const controls = <><Button size="icon-sm" variant="ghost" aria-label="Reload contexts" title="Reload contexts" disabled={query.isFetching} onClick={() => void query.refetch()}><RefreshCw className={query.isFetching ? "animate-spin" : ""} /></Button><select aria-label="JavaScript context" value={handle ?? ""} onChange={(event) => setHandle(event.target.value)} className="h-7 max-w-64 rounded bg-transparent px-2 font-mono text-xs"><option value="" disabled>Select context</option>{query.data?.map((entry) => <option key={entry.handle} value={entry.handle}>{entry.description || entry.handle} ({entry.handle})</option>)}</select>{selected?.inspectable !== undefined && <Button size="xs" variant="ghost" disabled={inspecting} aria-pressed={selected.inspectable} onClick={() => void toggleInspector()}>{selected.inspectable ? "Disable Web Inspector" : "Enable Web Inspector"}</Button>}</>;
  return <div className="flex h-full min-h-0 min-w-0 flex-col">{inspectorError && <p role="alert" className="p-2 text-xs text-destructive">{inspectorError}</p>}{query.error && <p role="alert" className="p-3 text-destructive">{query.error.message}</p>}<main className="min-h-0 min-w-0 flex-1">{handle && selected ? <Console key={handle} controls={controls} handle={handle} /> : <><div className="flex min-h-9 items-center gap-1 border-b px-2 py-1">{controls}</div><p className="p-6 text-sm text-muted-foreground">{query.isFetching ? "Loading contexts…" : "No JavaScript contexts found."}</p></>}</main></div>;
}
