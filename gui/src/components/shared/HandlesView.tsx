import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown, Copy, FolderOpen, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export interface Handle { fd: number | null; type: string; details: string; path?: string; open?: () => void }
export function endpoint(ip: string, port: number) { return `${ip.includes(":") ? `[${ip}]` : ip}:${port}`; }
function tone(type: string) {
  const value = type.toLowerCase();
  if (["socket", "tcp", "tcp6", "udp", "udp6"].includes(value)) return { row: "border-l-sky-500 bg-sky-500/[0.04]", badge: "bg-sky-500/15 text-sky-700 dark:text-sky-300" };
  if (["file", "vnode"].includes(value)) return { row: "border-l-emerald-500 bg-emerald-500/[0.04]", badge: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" };
  if (value === "pipe") return { row: "border-l-amber-500 bg-amber-500/[0.04]", badge: "bg-amber-500/15 text-amber-700 dark:text-amber-300" };
  if (["kqueue", "channel"].includes(value)) return { row: "border-l-violet-500 bg-violet-500/[0.04]", badge: "bg-violet-500/15 text-violet-700 dark:text-violet-300" };
  return { row: "border-l-muted-foreground/40", badge: "bg-muted text-muted-foreground" };
}
export function HandlesView({ rows, loading, error, refresh, interval, setInterval }: { rows: Handle[]; loading: boolean; error?: string; refresh: () => void; interval: number; setInterval: (value: number) => void }) {
  const [query, setQuery] = useState("");
  const [type, setType] = useState("all");
  const [sort, setSort] = useState<"fd" | "type" | "details">("fd");
  const [descending, setDescending] = useState(false);
  const [message, setMessage] = useState("");
  const counts = useMemo(() => rows.reduce<Record<string, number>>((counts, row) => { counts[row.type] = (counts[row.type] ?? 0) + 1; return counts; }, {}), [rows]);
  const filtered = useMemo(() => rows.filter((row) => (type === "all" || row.type === type) && `${row.fd ?? ""} ${row.type} ${row.details}`.toLowerCase().includes(query.trim().toLowerCase())).sort((a, b) => {
    const value = sort === "fd" ? (a.fd ?? -1) - (b.fd ?? -1) : a[sort].localeCompare(b[sort]);
    return descending ? -value : value;
  }), [rows, type, query, sort, descending]);
  async function copy(row: Handle) {
    try { await navigator.clipboard.writeText(row.details); setMessage(`Copied details for FD ${row.fd ?? "unknown"}`); }
    catch { setMessage("Copy failed. Select the path or endpoint to copy it manually."); }
  }
  return <section aria-label="Open handles" className="flex h-full min-h-0 min-w-0 flex-col">
    <div role="toolbar" aria-label="Handle controls" className="flex flex-wrap items-center gap-2 border-b p-3">
      <Input aria-label="Search handles" placeholder="Search path, endpoint, type or FD…" value={query} onChange={(event) => setQuery(event.target.value)} className="h-8 min-w-40 flex-1" />
      <label className="flex items-center gap-2 text-xs text-muted-foreground">Refresh<select aria-label="Handle refresh interval" className="h-8 rounded border bg-background px-2 text-foreground" value={interval} onChange={(event) => setInterval(Number(event.target.value))}><option value={0}>Manual</option><option value={5}>Every 5 s</option><option value={10}>Every 10 s</option><option value={60}>Every minute</option></select></label>
      <Button aria-label="Reload handles" title="Reload handles" size="icon-sm" variant="ghost" data-action="refresh" disabled={loading} onClick={refresh}><RefreshCw className={loading ? "animate-spin" : ""} /></Button>
    </div>
    <div className="flex flex-wrap items-center gap-1 border-b px-3 py-2" aria-label="Handle type filters"><Button size="xs" variant={type === "all" ? "secondary" : "ghost"} aria-pressed={type === "all"} onClick={() => setType("all")}>All {rows.length}</Button>{Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)).map(([name, count]) => <Button key={name} size="xs" variant={type === name ? "secondary" : "ghost"} aria-pressed={type === name} onClick={() => setType(type === name ? "all" : name)}>{name} {count}</Button>)}<span className="ml-auto text-xs text-muted-foreground" role="status" aria-label="Handle count">{filtered.length} / {rows.length} handles</span></div>
    {error && <p role="alert" className="border-b p-3 text-sm text-destructive">{error}</p>}
    {message && <p role="status" className="border-b px-3 py-1 text-xs">{message}</p>}
    <div className="min-h-0 flex-1 overflow-auto">
      <table aria-label="Open handles" className="w-full table-fixed text-xs">
        <thead className="sticky top-0 z-10 bg-background text-left text-muted-foreground"><tr>{([ ["fd", "FD"], ["type", "Type"], ["details", "Path / endpoint"] ] as const).map(([key, label]) => <th key={key} scope="col" aria-sort={sort === key ? descending ? "descending" : "ascending" : "none"} className={`border-b px-3 py-2 ${key === "fd" ? "w-16" : key === "type" ? "w-24" : ""}`}><button className="flex items-center gap-1 rounded focus-visible:outline-2 focus-visible:outline-ring" onClick={() => { if (sort === key) setDescending(!descending); else { setSort(key); setDescending(false); } }}>{label}{sort !== key ? <ArrowUpDown className="size-3" /> : descending ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" />}</button></th>)}<th className="w-44 border-b"><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>{filtered.map((row, index) => { const colors = tone(row.type); return <tr key={`${row.fd}-${row.type}-${index}`} data-handle-type={row.type} className={`border-b border-l-2 align-top hover:bg-accent/50 ${colors.row}`}><td className="px-3 py-3 font-mono tabular-nums">{row.fd ?? "—"}</td><td className="px-3 py-3"><span className={`rounded px-1.5 py-0.5 ${colors.badge}`}>{row.type}</span></td><td className="min-w-0 px-3 py-2 font-mono [overflow-wrap:anywhere]">{row.path ? <><span className="block font-medium">{row.path.split("/").at(-1) || row.path}</span><span className="block text-muted-foreground" title={row.path}>{row.path}</span></> : row.details ? <span className="block py-1">{row.details}</span> : <span className="block py-1 text-muted-foreground">No endpoint metadata</span>}</td><td className="px-1 py-2"><div className="flex flex-wrap items-center gap-1">{row.open && <Button size="icon-xs" variant="ghost" title="Reveal in Files" aria-label={`Reveal FD ${row.fd} in Files`} onClick={row.open}><FolderOpen /></Button>}{row.details && <Button size="icon-xs" variant="ghost" title="Copy full path or endpoint" aria-label={`Copy FD ${row.fd ?? "unknown"} details`} onClick={() => void copy(row)}><Copy /></Button>}</div></td></tr>; })}</tbody>
      </table>
      {!filtered.length && <p className="p-8 text-center text-sm text-muted-foreground">{loading ? "Loading handles…" : rows.length ? "No handles match these filters." : "No open handles reported."}</p>}
    </div>
  </section>;
}
