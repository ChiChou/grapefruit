import { useCallback, useEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Play, Square } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Platform, Status, useSession } from "@/context/SessionContext";
import { useList } from "@/lib/use-list";
import type { MemoryScanEvent } from "@/lib/rpc";

type DataType = "hex" | "utf8" | "utf16" | "int8" | "uint8" | "int16" | "uint16" | "int32" | "uint32" | "float" | "double";
interface Match { address: string; size: number; preview: Uint8Array }
const MAX = 10000;

function pattern(type: DataType, input: string) {
  const value = input.trim();
  if (!value) return null;
  if (type === "hex") return value;
  if (type === "utf8") return [...new TextEncoder().encode(value)].map((byte) => byte.toString(16).padStart(2, "0")).join(" ");
  if (type === "utf16") return [...value].flatMap((character) => { const code = character.charCodeAt(0); return [code & 255, code >> 8]; }).map((byte) => byte.toString(16).padStart(2, "0")).join(" ");
  const number = Number(value);
  if (!Number.isFinite(number)) return null;
  const sizes: Record<string, number> = { int8: 1, uint8: 1, int16: 2, uint16: 2, int32: 4, uint32: 4, float: 4, double: 8 };
  const buffer = new ArrayBuffer(sizes[type]), view = new DataView(buffer);
  if (type === "float") view.setFloat32(0, number, true);
  else if (type === "double") view.setFloat64(0, number, true);
  else if (type === "int8") view.setInt8(0, number);
  else if (type === "uint8") view.setUint8(0, number);
  else if (type === "int16") view.setInt16(0, number, true);
  else if (type === "uint16") view.setUint16(0, number, true);
  else if (type === "int32") view.setInt32(0, number, true);
  else view.setUint32(0, number, true);
  return [...new Uint8Array(buffer)].map((byte) => byte.toString(16).padStart(2, "0")).join(" ");
}

function preview(data: Uint8Array) {
  const value = data.slice(0, 16);
  return `${[...value].map((byte) => byte.toString(16).padStart(2, "0")).join(" ")}  ${[...value].map((byte) => byte >= 32 && byte < 127 ? String.fromCharCode(byte) : ".").join("")}`;
}

export function MemorySearch({ protections, unowned, match, reset, select }: { protections: string[]; unowned: boolean; match(address: string): void; reset(): void; select(address: string): void }) {
  const { platform, status, socket, fruity, droid } = useSession(), api = platform === Platform.Fruity ? fruity : droid;
  const [type, setType] = useState<DataType>("hex"), [input, setInput] = useState(""), [scanning, setScanning] = useState(false);
  const [results, setResults] = useState<Match[]>([]), [progress, setProgress] = useState({ current: 0, total: 0 }), [count, setCount] = useState(0), [selected, setSelected] = useState("");
  const host = useRef<HTMLDivElement>(null);
  const start = useMutation({ mutationFn: async () => { const value = pattern(type, input); if (!value || !api) throw new Error("Invalid pattern"); setResults([]); setCount(0); setProgress({ current: 0, total: 0 }); setSelected(""); reset(); setScanning(true); await api.memory.scan(value, protections, unowned); }, onError: () => setScanning(false) });
  const stop = useMutation({ mutationFn: async () => api?.memory.stopScan(), onSuccess: () => setScanning(false) });
  const event = useCallback((message: MemoryScanEvent, data?: ArrayBuffer) => {
    if (message.event === "match" && message.address) { setCount((value) => value + 1); match(message.address); setResults((items) => items.length >= MAX ? items : [...items, { address: message.address!, size: message.size ?? 0, preview: data ? new Uint8Array(data) : new Uint8Array() }]); }
    else if (message.event === "progress") setProgress({ current: message.current ?? 0, total: message.total ?? 0 });
    else if (message.event === "done") { setScanning(false); setCount(message.count ?? 0); }
  }, [match]);
  useEffect(() => { if (status !== Status.Ready || !socket) return; socket.on("memoryScan", event); return () => { socket.off("memoryScan", event); }; }, [status, socket, event]);
  const rows = useVirtualizer({ count: results.length, getScrollElement: () => host.current, estimateSize: () => 34, overscan: 12 });
  const keys = useList(host, { count: results.length, scroll: (index) => rows.scrollToIndex(index) });
  const encoded = pattern(type, input), ready = status === Status.Ready && !!api && !!encoded && !!protections.length && !scanning;
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-2 py-1">
      <select aria-label="Scan value type" value={type} onChange={(event) => setType(event.target.value as DataType)} className="h-7 rounded border bg-background px-2 text-xs">{["hex", "utf8", "utf16", "int8", "uint8", "int16", "uint16", "int32", "uint32", "float", "double"].map((item) => <option key={item} value={item}>{item.toUpperCase()}</option>)}</select>
      <Input aria-label="Memory scan value" value={input} onChange={(event) => setInput(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && ready) start.mutate(); }} placeholder={type === "hex" ? "AA BB CC ??" : "Value"} className="h-7 min-w-40 max-w-sm flex-1 font-mono text-xs" />
      {scanning ? <Button size="xs" variant="outline" disabled={stop.isPending} onClick={() => stop.mutate()}><Square />Stop</Button> : <Button size="xs" variant="secondary" disabled={!ready || start.isPending} onClick={() => start.mutate()}><Play />Scan</Button>}
      <span className="text-[11px] text-muted-foreground">{protections.join(", ")}{unowned ? ", outside images" : ""}</span>
      {scanning && <Progress value={progress.total ? progress.current / progress.total * 100 : 0} className="max-w-48 flex-1" />}
      <span className="ml-auto text-[11px] tabular-nums text-muted-foreground">{scanning ? `${progress.current} / ${progress.total} ranges, ` : ""}{count} matches</span>
    </div>
    {!results.length ? <p className="p-4 text-xs text-muted-foreground">{scanning ? "Matches will appear as ranges are scanned." : "Enter a value to scan the currently filtered readable ranges."}</p> : <div ref={host} {...keys} className="min-h-0 flex-1 overflow-auto" aria-label="Memory scan matches"><div style={{ height: rows.getTotalSize(), position: "relative" }}>{rows.getVirtualItems().map((row) => { const item = results[row.index]; return <button key={item.address} data-nav-index={row.index} aria-pressed={selected === item.address} onClick={() => { setSelected(item.address); select(item.address); }} className="absolute inset-x-0 grid grid-cols-[9rem_minmax(0,1fr)] items-center gap-3 border-b border-border/30 px-3 text-left font-mono text-xs hover:bg-muted/40 aria-pressed:bg-accent" style={{ height: row.size, transform: `translateY(${row.start}px)` }}><span>{item.address}</span><span className="truncate text-muted-foreground">{preview(item.preview)}</span></button>; })}</div></div>}
  </div>;
}
