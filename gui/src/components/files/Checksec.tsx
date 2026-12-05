import { useCallback, useEffect, useRef, useState } from "react";
import { ShieldCheck, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { File, Location } from "@/lib/analysis/types";
import type { Progress, Row } from "@/lib/checksec/types";

import { ChecksecReport } from "@/components/shared/ChecksecReport";
function Report({ row }: { row: Row }) {
  if (row.error) return <p role="alert" className="p-4 text-sm text-destructive">{row.error}</p>;
  if (row.unsupported) return <p className="p-4 text-sm text-muted-foreground">Unsupported executable format.</p>;
  return <>{row.report?.slices.map((slice, index) => <ChecksecReport key={index} result={slice} />)}</>;
}

export function Checksec({ file, navigate }: { file: File; navigate: (location: Location) => void }) {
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
    if (file.kind === "archive") return;
    start();
    return () => { worker.current?.terminate(); clearTimeout(timer.current); };
  }, [file.kind, start]);
  const row = rows.find((row) => row.id === selected);
  if (file.kind !== "archive") return <div className="h-full overflow-auto">
    {running && <p role="status" className="flex items-center gap-2 p-4 text-xs text-muted-foreground"><Loader2 className="size-3 animate-spin" />Analyzing…</p>}
    {error && <p role="alert" className="p-4 text-xs text-destructive">{error}</p>}
    {row && <Report row={row} />}
  </div>;
  return <div className="flex h-full min-h-0 flex-col">
    <header className="flex flex-wrap items-center gap-3 border-b p-3">
      <ShieldCheck className="size-4" /><span className="text-sm font-medium">Checksec</span>
      <span role="status" className="min-w-0 flex-1 truncate text-xs text-muted-foreground" title={progress?.current}>{running ? `${progress?.done ?? 0} / ${progress?.total ?? "…"} entries · ${progress?.current ?? "Starting…"}` : progress?.complete ? `${rows.filter((row) => row.report).length} reports · ${rows.filter((row) => row.unsupported).length} unsupported · ${rows.filter((row) => row.error).length} errors` : progress ? "Stopped · partial results" : "ELF and Mach-O static analysis"}</span>
      {running ? <Button size="sm" variant="outline" onClick={stop}><Loader2 className="size-3 animate-spin" />Stop</Button> : <Button size="sm" variant="outline" onClick={start}>{progress ? "Scan again" : file.kind === "archive" ? "Scan archive" : "Scan binary"}</Button>}
    </header>
    {error && <p role="alert" className="p-3 text-xs text-destructive">{error}</p>}
    <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
      <div className="max-h-[40%] overflow-auto border-b lg:max-h-none lg:w-2/5 lg:shrink-0 lg:border-b-0 lg:border-r">
        {!rows.length && <p className="p-4 text-xs text-muted-foreground">{running ? "Looking for binaries by file signature…" : progress?.complete ? "No supported binaries found." : "Scan to inspect executables and libraries, including extensionless files. Nested archives are not expanded."}</p>}
        {rows.map((entry) => <button key={entry.id} onClick={() => select(entry.id)} aria-pressed={entry.id === selected} className={`block w-full border-b px-3 py-2 text-left text-xs hover:bg-accent ${entry.id === selected ? "bg-accent" : ""}`}><span className="block break-all font-mono">{entry.name}</span><span className="mt-1 block text-muted-foreground">{entry.format} · {entry.error ? "Error" : entry.unsupported ? "Unsupported" : entry.report?.slices.map((slice) => slice.arch).join(", ")}</span></button>)}
      </div>
      <div className="min-h-0 min-w-0 flex-1 overflow-auto">{row && <><div className="flex items-center gap-2 border-b px-4 py-2"><span className="min-w-0 flex-1 break-all font-mono text-xs">{row.name}</span>{file.kind === "archive" && <Button variant="ghost" size="sm" onClick={() => navigate({ section: "contents", item: row.id })}>Preview</Button>}</div><Report row={row} /></>}</div>
    </div>
  </div>;
}
