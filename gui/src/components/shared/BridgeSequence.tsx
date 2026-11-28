import { useEffect, useId, useRef, type RefObject } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { time, type Message } from "@/lib/bridge-sequence";
export function BridgeSequence({ entries, selected, select, scrollRef, lanes = ["Dart", "Native"], left = "dart" }: { entries: Message[]; selected: number | null; select(id: number): void; scrollRef?: RefObject<HTMLDivElement | null>; lanes?: [string, string]; left?: string }) {
  const own = useRef<HTMLDivElement>(null), host = scrollRef ?? own;
  const marker = useId().replace(/:/g, "");
  const virtual = useVirtualizer({ count: entries.length, getScrollElement: () => host.current, estimateSize: () => 64, overscan: 8, getItemKey: (index) => entries[index].id });
  useEffect(() => { if (selected === null) return; const index = entries.findIndex((entry) => entry.id === selected); if (index >= 0) virtual.scrollToIndex(index, { align: "auto" }); }, [selected, entries, virtual]);
  const origin = entries.length ? time(entries[0]) : 0;
  return <div className="flex min-h-0 flex-1 flex-col" aria-label="Bridge sequence">
    <div className="relative h-9 shrink-0 border-b text-xs text-muted-foreground"><span className="absolute left-3 top-2">Elapsed</span><span className="absolute left-[30%] top-2 -translate-x-1/2">{lanes[0]}</span><span className="absolute left-[80%] top-2 -translate-x-1/2">{lanes[1]}</span></div>
    <div ref={host} className="min-h-0 flex-1 overflow-auto" role="listbox" aria-label="Bridge messages" tabIndex={0} onKeyDown={(event) => {
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
      event.preventDefault(); const index = entries.findIndex((entry) => entry.id === selected);
      const next = event.key === "Home" ? 0 : event.key === "End" ? entries.length - 1 : Math.max(0, Math.min(entries.length - 1, index + (event.key === "ArrowDown" ? 1 : -1)));
      if (entries[next]) select(entries[next].id);
    }}>
      {!entries.length && <p className="p-3 text-xs text-muted-foreground">No captured messages match this view.</p>}
      <div style={{ height: virtual.getTotalSize(), position: "relative" }}>{virtual.getVirtualItems().map((row) => {
        const entry = entries[row.index], reply = entry.event.phase === "result" || Object.hasOwn(entry.event, "result"), forward = entry.direction === left;
        return <button key={entry.id} role="option" tabIndex={-1} aria-selected={selected === entry.id} aria-label={`${entry.channel} / ${entry.method} / ${reply ? "result" : "message"}`} onClick={() => select(entry.id)} className={`absolute inset-x-0 text-left text-xs hover:bg-muted/50 ${selected === entry.id ? "bg-muted" : ""}`} style={{ top: row.start, height: row.size }}>
          <span className="absolute left-3 top-6 font-mono text-[11px] text-muted-foreground">{Math.max(0, time(entry)-origin)} ms</span>
          <svg className="h-full w-full" aria-hidden="true"><defs><marker id={`${marker}-${entry.id}`} markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto-start-reverse"><path d="M0,0 L6,3 L0,6 Z" fill="currentColor" /></marker></defs><line x1="30%" x2="30%" y1="0" y2="64" stroke="currentColor" className="text-border" /><line x1="80%" x2="80%" y1="0" y2="64" stroke="currentColor" className="text-border" /><line x1={forward ? "30%" : "80%"} x2={forward ? "80%" : "30%"} y1="34" y2="34" stroke="currentColor" strokeDasharray={reply ? "4 3" : undefined} markerEnd={`url(#${marker}-${entry.id})`} className={reply ? "text-muted-foreground" : "text-primary"} /></svg>
          <span className="absolute left-[32%] right-[22%] top-1 truncate font-mono" title={entry.method}>{entry.method}</span><span className="absolute left-[32%] right-[22%] top-10 truncate text-[11px] text-muted-foreground" title={entry.channel}>{entry.channel}</span>
        </button>;
      })}</div>
    </div>
  </div>;
}
