import { useCallback, useEffect, useRef, useState } from "react";
import { Search, RefreshCw, Square, X, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { Check } from "@/lib/checksec/types";
import type { File } from "@/lib/analysis/types";
import type { Progress, Row } from "@/lib/checksec/types";

import { CheckBadge, ChecksecReport } from "@/components/shared/ChecksecReport";
function Report({ row }: { row: Row }) {
  if (row.error) return <p role="alert" className="p-4 text-sm text-destructive">{row.error}</p>;
  if (row.unsupported) return <p className="p-4 text-sm text-muted-foreground">Unsupported executable format.</p>;
  return <>{row.report?.slices.map((slice, index) => <ChecksecReport key={index} result={slice} />)}</>;
}

export function Checksec({ file }: { file: File }) {
  const [rows, setRows] = useState<Row[]>([]);
  const [progress, setProgress] = useState<Progress>();
  const [selected, select] = useState<string>();
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const worker = useRef<Worker | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const stop = useCallback(() => { worker.current?.terminate(); worker.current = null; clearTimeout(timer.current); setRunning(false); }, []);
  useEffect(() => () => { worker.current?.terminate(); clearTimeout(timer.current); }, []);
  const start = useCallback(() => {
    stop(); setRows([]); select(undefined); setError(""); setProgress(undefined); setRunning(true);
    const task = new Worker(new URL("../../lib/checksec/scan.worker.ts", import.meta.url), { type: "module" });
    worker.current = task;
    const timeout = () => { clearTimeout(timer.current); timer.current = setTimeout(() => { setError("Scan timed out while processing an entry. Partial results are retained."); stop(); }, 120_000); };
    task.onmessage = ({ data }: MessageEvent<Progress>) => {
      setProgress(data);
      if (data.row) { setRows((rows) => [...rows, data.row!]); select((selected) => selected ?? data.row!.id); }
      if (data.error) setError(data.error);
      if (data.complete) stop(); else timeout();
    };
    task.onerror = (event) => { setError(event.message || "Scanner failed"); stop(); };
    timeout(); task.postMessage({ data: file.data, archive: file.kind === "archive", name: file.name });
  }, [file.data, file.kind, file.name, stop]);
  useEffect(() => {
    start();
    return () => { worker.current?.terminate(); clearTimeout(timer.current); };
  }, [file.kind, start]);
  const row = rows.find((row) => row.id === selected);
  if (file.kind !== "archive") return <div className="h-full overflow-auto">
    {running && <p role="status" className="flex items-center gap-2 p-4 text-xs text-muted-foreground"><Loader2 className="size-3 animate-spin" />Analyzing…</p>}
    {error && <p role="alert" className="p-4 text-xs text-destructive">{error}</p>}
    {row && <Report row={row} />}
  </div>;
  return <ArchiveResults rows={rows} progress={progress} running={running} error={error} start={start} stop={stop} />;
}

function ArchiveResults({ rows, progress, running, error, start, stop }: {
  rows: Row[]; progress?: Progress; running: boolean; error: string;
  start(): void; stop(): void;
}) {
  const [search, setSearch] = useState("");
  const [attention, setAttention] = useState(false);
  const [detail, setDetail] = useState<{ row: Row; arch: string; check: Check }>();
  const entries = rows.flatMap<{ row: Row; slice: NonNullable<Row["report"]>["slices"][number] | undefined; index: number }>((row) => row.report?.slices.length ? row.report.slices.map((slice, index) => ({ row, slice, index })) : [{ row, slice: undefined, index: 0 }]);
  const columns = [...new Map(entries.flatMap(({ slice }) => slice?.checks.map((check) => [check.id, check.name] as const) ?? [])).entries()];
  const visible = entries.filter(({ row, slice }) => `${row.name} ${slice?.arch ?? ""}`.toLowerCase().includes(search.toLowerCase()) && (!attention || row.error || slice?.errors.length || slice?.checks.some((check) => check.status === "fail")));
  const empty = rows.length === 0;
  useEffect(() => { if (empty) setDetail(undefined); }, [empty]);
  return <div className="flex h-full min-h-0 flex-col">
    <header className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-2">
      <span role="status" className="mr-auto flex min-w-0 items-center gap-2 text-xs text-muted-foreground" title={progress?.current}>
        {running && <Loader2 className="size-3.5 shrink-0 animate-spin" />}
        {running ? `${progress?.done ?? 0} / ${progress?.total ?? "…"} entries · ${rows.filter((row) => row.report).length} reports` : progress?.complete ? `${rows.filter((row) => row.report).length} reports · ${rows.filter((row) => row.error).length} errors` : "Stopped · partial results"}
      </span>
      <Button size="sm" variant={attention ? "secondary" : "ghost"} aria-pressed={attention} onClick={() => setAttention(!attention)}>Needs attention</Button>
      <div className="relative w-56"><Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" /><Input aria-label="Filter binaries" placeholder="Filter binaries…" value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-7 text-xs" /></div>
      {running ? <Button size="icon-sm" variant="ghost" aria-label="Stop scan" title="Stop scan" onClick={stop}><Square className="size-3.5" /></Button> : <Button size="icon-sm" variant="ghost" aria-label="Scan again" title="Scan again" onClick={start}><RefreshCw className="size-3.5" /></Button>}
    </header>
    {running && <div role="progressbar" aria-label="Archive scan" aria-valuemin={0} aria-valuemax={progress?.total || 1} aria-valuenow={progress?.done ?? 0} className="h-0.5 shrink-0 bg-muted"><div className="h-full bg-primary transition-[width]" style={{ width: `${progress?.total ? progress.done / progress.total * 100 : 0}%` }} /></div>}
    {error && <p role="alert" className="border-b p-3 text-xs text-destructive">{error}</p>}
    <div className="min-h-0 flex-1 overflow-auto">
      <table aria-label="Archive security results" className="w-full border-separate border-spacing-0 text-xs">
        <thead className="sticky top-0 z-20 bg-background"><tr>
          <th className="sticky left-0 z-30 min-w-64 border-b bg-background px-3 py-2 text-left font-medium">Binary</th>
          <th className="border-b px-3 py-2 text-left font-medium">Architecture</th>
          {columns.map(([id, name]) => <th key={id} className="whitespace-nowrap border-b px-3 py-2 text-left font-medium">{name}</th>)}
        </tr></thead>
        <tbody>{visible.map(({ row, slice, index }) => <tr key={`${row.id}:${index}`} className="group">
          <th scope="row" className="sticky left-0 z-10 max-w-80 border-b bg-background px-3 py-2 text-left font-normal group-hover:bg-muted">
            <div className="flex items-center gap-2"><span className="min-w-0 flex-1 truncate font-medium" title={row.name}>{row.name.split("/").at(-1)}</span>{row.error && <span className="text-[10px] text-destructive" title={row.error}>Error</span>}</div>
            <span className="block truncate font-mono text-[10px] text-muted-foreground" title={row.name}>{row.name.includes("/") ? row.name.slice(0, row.name.lastIndexOf("/")) : row.format}</span>
          </th>
          <td className="whitespace-nowrap border-b px-3 py-2 text-muted-foreground">{slice?.arch ?? row.format}{!!slice?.errors.length && <span className="ml-2 text-amber-700 dark:text-amber-400" title={slice.errors.join("\n")}>Partial</span>}</td>
          {row.error || row.unsupported ? <td colSpan={Math.max(1, columns.length)} className="border-b px-3 py-2 text-destructive"><span role={row.error ? "alert" : undefined}>{row.error ?? "Unsupported format"}</span></td> : columns.map(([id]) => {
            const check = slice?.checks.find((check) => check.id === id);
            return <td key={id} className="whitespace-nowrap border-b p-0 group-hover:bg-muted/30">{check ? <button type="button" aria-label={`${row.name} ${slice!.arch}: ${check.name} — ${check.value}`} aria-pressed={detail?.row.id === row.id && detail?.arch === slice!.arch && detail?.check.id === id} onClick={() => setDetail({ row, arch: slice!.arch, check })} className="block h-full w-full px-3 py-3 text-left hover:bg-muted aria-pressed:bg-muted"><CheckBadge check={check} /></button> : <span className="px-3 text-muted-foreground" title="Not applicable">—</span>}</td>;
          })}
        </tr>)}</tbody>
      </table>
      {!visible.length && <p className="p-6 text-center text-xs text-muted-foreground">{rows.length ? "No matching binaries" : running ? "Looking for executables and libraries…" : "No binaries found"}</p>}
    </div>
    {detail && <section aria-label="Check evidence" className="max-h-[35%] shrink-0 overflow-auto border-t bg-muted/20 px-4 py-3 text-xs">
      <header className="mb-2 flex items-center gap-3"><span className="font-medium">{detail.check.name}</span><CheckBadge check={detail.check} /><span className="min-w-0 flex-1 truncate text-muted-foreground" title={detail.row.name}>{detail.row.name} · {detail.arch}</span><Button size="icon-xs" variant="ghost" aria-label="Close evidence" onClick={() => setDetail(undefined)}><X className="size-3.5" /></Button></header>
      {detail.check.evidence.map((entry, index) => <p key={index} className="mb-1 max-w-5xl break-words leading-relaxed text-muted-foreground">{entry.description}</p>)}
    </section>}
  </div>;
}
