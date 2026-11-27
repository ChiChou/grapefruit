import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Filter, Trash2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { JSConsoleInput, JSSyntax } from "@/components/shared/JSCConsoleInput";
import { JSCValue, type ValueReader } from "@/components/shared/JSCValue";
import { useRepl } from "@/context/useRepl";
import { Platform, useSession } from "@/context/SessionContext";
import { fridaComplete } from "@/lib/frida-complete";
import type { Value } from "@agent/common/console";

interface Entry {
  id: number;
  source: string;
  status: "loading" | "success" | "error";
  value?: Value;
  exception?: boolean;
  error?: string;
}

function message(value: unknown) {
  if (typeof value === "string") return value;
  if (value instanceof Error) return value.message;
  if (value && typeof value === "object" && "message" in value) return String(value.message);
  return String(value);
}

let serial = 0;

export function FridaConsoleTab() {
  const { fruity, droid, platform } = useSession();
  const api = platform === Platform.Droid ? droid : fruity;
  const { consumeRun, runRequest } = useRepl();
  const [entries, setEntries] = useState<Entry[]>([]);
  const [code, setCode] = useState("");
  const [filter, setFilter] = useState("");
  const history = useRef<string[]>([]);
  const position = useRef(0);
  const draft = useRef("");
  const handled = useRef(0);
  const output = useRef<HTMLDivElement>(null);
  const reader = useMemo<ValueReader | undefined>(() => api ? {
    properties: (id, start = 0) => api.script.properties(id, start),
    getter: (id, key, symbol) => api.script.getter(id, key, symbol),
    valueText: (id) => api.script.valueText(id),
    bytes: (id, start = 0) => api.script.bytes(id, start),
  } : undefined, [api]);
  const complete = useMemo(() => fridaComplete(api ? (source) => api.script.complete(source) : undefined), [api]);

  const visible = useMemo(() => {
    const value = filter.trim().toLowerCase();
    if (!value) return entries;
    return entries.filter((entry) => `${entry.source} ${entry.error ?? ""} ${entry.value?.description ?? ""}`.toLowerCase().includes(value));
  }, [entries, filter]);

  useEffect(() => {
    output.current?.scrollTo({ top: output.current.scrollHeight });
  }, [entries]);

  const run = useCallback((source: string) => {
    if (!source.trim()) return;
    const id = ++serial;
    setEntries((rows) => [...rows, { id, source, status: "loading" as const }].slice(-100));
    history.current = [...history.current.filter((value) => value !== source), source].slice(-100);
    position.current = history.current.length;
    draft.current = "";
    setCode("");
    if (!api) {
      setEntries((rows) => rows.map((row) => row.id === id ? { ...row, status: "error", error: "Target is disconnected." } : row));
      return;
    }
    void api.script.evaluate(source, "console").then((result) => {
      setEntries((rows) => rows.map((row) => row.id === id ? { ...row, status: "success", ...result } : row));
    }).catch((error) => {
      setEntries((rows) => rows.map((row) => row.id === id ? { ...row, status: "error", error: message(error) } : row));
    });
  }, [api]);

  useEffect(() => {
    if (!runRequest || handled.current === runRequest.id) return;
    handled.current = runRequest.id;
    consumeRun(runRequest.id);
    run(runRequest.code);
  }, [consumeRun, run, runRequest]);

  const recall = (direction: -1 | 1) => {
    if (position.current === history.current.length) draft.current = code;
    position.current = Math.max(0, Math.min(history.current.length, position.current + direction));
    setCode(position.current === history.current.length ? draft.current : history.current[position.current]);
  };

  return <div className="flex h-full min-h-0 flex-col">
    <div role="toolbar" aria-label="Frida console controls" className="flex min-h-9 shrink-0 items-center gap-1 border-b px-2 py-1">
      <Button size="icon-sm" variant="ghost" aria-label="Clear console" title="Clear console and release values" onClick={() => { setEntries([]); void api?.script.clearValues(); }}><Trash2 /></Button>
      <span aria-hidden="true" className="mx-1 h-5 border-l" />
      <div className="relative min-w-28 max-w-xl flex-1">
        <Filter className="absolute left-2 top-1.5 size-3.5 text-muted-foreground" />
        <Input aria-label="Filter Frida console" placeholder="Filter" value={filter} onChange={(event) => setFilter(event.target.value)} className="h-7 w-full pl-7 text-xs" />
      </div>
      <span className="px-2 text-[11px] tabular-nums text-muted-foreground">{visible.length}</span>
    </div>
    <div ref={output} aria-label="Frida console output" className="min-h-0 flex-1 overflow-auto">
      {visible.map((entry) => <section key={entry.id} aria-label={`Evaluation ${entry.id}`} className="border-b border-border/70 py-1">
        <div className="grid grid-cols-[1.25rem_minmax(0,1fr)] px-2"><span aria-hidden="true" className="text-base leading-5 text-blue-600 dark:text-blue-400">›</span><pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-xs leading-5"><JSSyntax code={entry.source} /></pre></div>
        <div className="pl-7 pr-2 font-mono text-xs leading-5">{entry.status === "loading" ? <Spinner className="size-3" /> : entry.status === "error" ? <p role="alert" className="text-destructive">{entry.error}</p> : entry.value && reader ? <><span className={entry.exception ? "text-destructive" : "sr-only"}>{entry.exception ? "Uncaught exception" : "Result"}</span><JSCValue reader={reader} name={`Result ${entry.id}`} value={entry.value} showName={false} /></> : null}</div>
      </section>)}
    </div>
    <JSConsoleInput ariaLabel="Frida REPL input" complete={complete} disabled={!api} history={recall} placeholder={api ? "Evaluate in Frida agent" : "Target disconnected"} run={() => run(code)} setValue={(value) => { setCode(value); draft.current = value; position.current = history.current.length; }} value={code} />
  </div>;
}
