import { ContextMenu } from "@base-ui/react/context-menu";
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useReader } from "@/lib/disasm/reader";
import { useDecoder } from "@/lib/disasm/resolve";
import { connectors } from "@/lib/disasm/connectors";
import { hex } from "@/lib/disasm/range";
import type { Annotation, Bounds, Op, Xref } from "@/lib/disasm/types";
import { highlight } from "@/lib/syntax/highlight";
import { LiveMinimap, type MinimapState } from "./LiveMinimap";

const height = 22;
const page = 4096n;
const limit = 8192;

type Props = {
  address: string; bounds: Bounds; selected: string; origin: bigint; notes: Record<string, Annotation>; bytes: boolean;
  symbol(address: string): string | undefined;
  onMinimap?(state: MinimapState): void;
  onViewport(first: string, last: string): void;
  onSelect(address: string): void; onFollow(ref: Xref): void; onFunction(mode: "graph" | "decompiler", address: string): void; onView(mode: "linear" | "hex" | "sections", address: string): void;
};

export function LiveLinear(props: Props) {
  const read = useReader();
  const decoder = useDecoder();
  return <Linear {...props} read={read} decoder={decoder} />;
}

export function Linear({ address, bounds, selected, origin, notes, bytes, symbol, onSelect, onFollow, onFunction, onView, onViewport, onMinimap, read, decoder }: Props & {
  read: ReturnType<typeof useReader>;
  decoder: ReturnType<typeof useDecoder>;
}) {
  const marker = useId();
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => { if (root.current?.clientHeight) root.current.focus(); }, []);
  const pending = useRef<AbortController | null>(null);
  const anchor = useRef<number | null>(null);
  const [window, setWindow] = useState<{ start: bigint; ops: Op[] }>({ start: BigInt(address), ops: [] });
  const [viewport, setViewport] = useState({ top: 0, size: 600 });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const start = BigInt(bounds.start), end = BigInt(bounds.end);
  const decode = useCallback(async (at: bigint, size: number, signal: AbortSignal) => {
    // Include a preceding block for nonadjacent address construction across pages.
    const context = at - start > page ? at - page : start;
    const data = await read(hex(context), Number(at - context) + size, signal);
    const ops = await decoder(hex(context), data, signal);
    return ops.filter((op) => BigInt(op.address) >= at);
  }, [read, decoder, start]);
  const seek = useCallback(async (target: string) => {
    pending.current?.abort();
    const abort = new AbortController(); pending.current = abort;
    setBusy(true); setError("");
    const pc = BigInt(target);
    const at = pc - 128n > start ? pc - 128n : start;
    const size = Number(end - at < page ? end - at : page);
    try {
      const ops = await decode(at, size, abort.signal);
      abort.signal.throwIfAborted();
      anchor.current = Number((pc - at) / 4n) * height;
      setWindow({ start: at, ops });
    } catch (e) { if (!abort.signal.aborted) setError(e instanceof Error ? e.message : String(e)); }
    finally { if (pending.current === abort) { pending.current = null; setBusy(false); } }
  }, [decode, end, start]);
  useEffect(() => { void seek(address); return () => { pending.current?.abort(); }; }, [address, seek]);
  useLayoutEffect(() => {
    const element = root.current;
    if (!element) return;
    const resize = () => setViewport({ top: element.scrollTop, size: element.clientHeight });
    const observer = new ResizeObserver(resize); observer.observe(element); resize();
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const element = root.current;
    if (!element) return;
    let remainder = 0;
    const wheel = (event: WheelEvent) => {
      if (event.ctrlKey || event.shiftKey || Math.abs(event.deltaX) > Math.abs(event.deltaY)) return;
      event.preventDefault();
      remainder += event.deltaY * (event.deltaMode === 1 ? height : event.deltaMode === 2 ? element.clientHeight : 1);
      const lines = Math.trunc(remainder / height);
      if (lines) { element.scrollTop = Math.round(element.scrollTop / height) * height + lines * height; remainder -= lines * height; }
    };
    element.addEventListener("wheel", wheel, { passive: false });
    return () => element.removeEventListener("wheel", wheel);
  }, []);
  useLayoutEffect(() => {
    if (anchor.current === null || !root.current) return;
    root.current.scrollTop = anchor.current;
    anchor.current = null;
    setViewport({ top: root.current.scrollTop, size: root.current.clientHeight });
  }, [window]);
  const extend = useCallback(async (before: boolean) => {
    if (pending.current || !window.ops.length) return;
    const edge = before ? window.start : window.start + BigInt(window.ops.length * 4);
    const at = before ? (edge - page > start ? edge - page : start) : edge;
    const size = Number(before ? edge - at : (end - at < page ? end - at : page));
    if (size < 4) return;
    const abort = new AbortController(); pending.current = abort; setBusy(true);
    try {
      const ops = await decode(at, size, abort.signal);
      abort.signal.throwIfAborted();
      const combined = before ? [...ops, ...window.ops] : [...window.ops, ...ops];
      const removed = Math.max(0, combined.length - limit);
      anchor.current = (root.current?.scrollTop ?? 0) + (before ? ops.length : -removed) * height;
      setWindow({ start: before ? at : window.start + BigInt(removed * 4), ops: before ? combined.slice(0, limit) : combined.slice(removed) });
    } catch (e) { if (!abort.signal.aborted) setError(e instanceof Error ? e.message : String(e)); }
    finally { if (pending.current === abort) { pending.current = null; setBusy(false); } }
  }, [decode, end, start, window]);
  useEffect(() => {
    if (busy || error || !window.ops.length) return;
    if (viewport.top < height * 8 && window.start > start) void extend(true);
    else if (viewport.top + viewport.size > (window.ops.length - 32) * height && window.start + BigInt(window.ops.length * 4) < end) void extend(false);
  }, [busy, error, extend, start, end, viewport, window]);
  const first = Math.max(0, Math.floor(viewport.top / height) - 12);
  const last = Math.min(window.ops.length, Math.ceil((viewport.top + viewport.size) / height) + 12);
  const links = useMemo(() => connectors(window.ops, first, last), [window.ops, first, last]);
  const rows = useMemo(() => window.ops.slice(first, last).map((op) => ({ op, html: highlight(op.text.replace(/^(\S+)\s*/, (_, mnemonic: string) => mnemonic.padEnd(9)), "assembly") })), [first, last, window.ops]);
  const top = window.start + BigInt(Math.min(Math.floor(viewport.top / height), Math.max(0, window.ops.length - 1)) * 4);
  useEffect(() => {
    const element = root.current;
    if (!window.ops.length || !element || viewport.size === 0 || anchor.current !== null) return;
    // Ignore a render's old viewport while a new page restores its scroll anchor.
    if (element.scrollTop !== viewport.top || element.clientHeight !== viewport.size) return;
    const bottom = top + BigInt(Math.max(1, Math.ceil(viewport.size / height)) * 4);
    onViewport(hex(top), hex(bottom < end ? bottom : end));
  }, [top, viewport.top, viewport.size, window.ops.length, end, onViewport]);
  const { start: mapStart, end: mapEnd, name: mapName } = bounds;
  const visibleCount = Math.max(1, Math.ceil(viewport.size / height));
  useEffect(() => {
    if (viewport.size > 0) onMinimap?.({ bounds: { start: mapStart, end: mapEnd, name: mapName }, ops: window.ops, top, count: visibleCount });
  }, [mapStart, mapEnd, mapName, window.ops, top, visibleCount, viewport.size, onMinimap]);
  return <ContextMenu.Root><div className="flex h-full min-h-0 min-w-0">
    <div className="flex min-w-0 flex-1 flex-col">
      <ContextMenu.Trigger ref={root} onContextMenu={(event) => { const row = (event.target as Element).closest("[data-address]"); if (row) onSelect(row.getAttribute("data-address")!); }} role="region" aria-label="Linear disassembly" aria-busy={busy} tabIndex={0} className="syntax min-h-0 min-w-0 flex-1 overflow-auto font-mono text-[13px] outline-none" style={{ overflowAnchor: "none", scrollBehavior: "auto" }}
        onScroll={(event) => {
          const element = event.currentTarget;
          const top = Math.min(element.scrollHeight - element.clientHeight, Math.max(0, Math.round(element.scrollTop / height) * height));
          if (element.scrollTop !== top) element.scrollTop = top;
          setViewport({ top: element.scrollTop, size: element.clientHeight });
        }}
        onKeyDown={(event) => {
          if (!event.ctrlKey && !event.metaKey && !event.altKey && (event.key.toLowerCase() === "d" || event.code === "Space")) { event.preventDefault(); event.stopPropagation(); onFunction(event.key.toLowerCase() === "d" ? "decompiler" : "graph", selected); }
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault(); const target = BigInt(selected) + (event.key === "ArrowDown" ? 4n : -4n);
            if (target < start || target >= end) return;
            onSelect(hex(target));
            const index = Number((target - window.start) / 4n);
            if (index < 0 || index >= window.ops.length) void seek(hex(target));
            else if (index * height < viewport.top || (index + 1) * height > viewport.top + viewport.size) root.current!.scrollTop = Math.max(0, index * height - viewport.size / 2);
          }
        }}>
        <div className="relative min-w-full" style={{ height: window.ops.length * height }}>
          <svg aria-label="Branch connectors" className="absolute left-0 top-0 z-10 pointer-events-none" width="78" height={window.ops.length * height}>
            <defs><marker id={marker} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L8 4 L0 8" fill="context-stroke" /></marker></defs>
            {links.map((edge) => <path key={`${edge.from}:${edge.to}`} data-branch-target={edge.target} d={`M72 ${edge.from * height + height / 2} H${62 - edge.lane * 7} V${edge.to * height + height / 2} H72`} fill="none" stroke={edge.call ? "var(--r2-c35)" : "var(--r2-c32)"} strokeWidth={selected === window.ops[edge.from].address ? 2 : 1} strokeDasharray={edge.conditional ? "4 3" : undefined} opacity={selected === window.ops[edge.from].address ? 1 : 0.6} markerEnd={`url(#${marker})`} className="pointer-events-auto cursor-pointer" onClick={() => onFollow({ from: window.ops[edge.from].address, to: edge.target, kind: edge.call ? "call" : "jump" })} />)}
          </svg>
          {rows.map(({ op, html }, index) => {
            const note = notes[(BigInt(op.address) - origin).toString(16)];
            return <div key={op.address} data-address={op.address} data-selected={selected === op.address || undefined} className={`absolute left-0 flex min-w-full w-max items-center whitespace-pre px-3 hover:bg-muted/50 ${selected === op.address ? "bg-muted" : ""}`} style={{ top: (first + index) * height, height, paddingLeft: 84 }}>
              <button type="button" className="text-left" onClick={() => { onSelect(op.address); root.current?.focus(); }}>
                <span className="inline-block w-[18ch] text-muted-foreground">{op.address}{" "}</span>{bytes && <span data-instruction-bytes className="inline-block w-[12ch] text-muted-foreground/70">{op.bytes}{"  "}</span>}<span dangerouslySetInnerHTML={{ __html: html }} />
              </button>
              {(op.refs ?? []).map((ref) => <span key={`${ref.to}:${ref.kind}`} className="text-muted-foreground">{"  ; "}<button className="text-primary hover:underline" title={ref.kind === "data" ? "Open address" : "Jump to instruction"} onClick={() => onFollow(ref)}>{ref.to}{(symbol(ref.to) ?? ref.name) ? ` <${symbol(ref.to) ?? ref.name}>` : ""}</button>{ref.text ? ` ${JSON.stringify(ref.text)}` : ""}</span>)}
              {!note?.name && symbol(op.address) && !symbol(op.address)?.includes("+0x") && <span className="hljs-symbol">{`  <${symbol(op.address)}>`}</span>}
              {note?.name && <span className="hljs-symbol">{`  <${note.name}>`}</span>}{note?.comment && <span className="hljs-comment">{`  ; ${note.comment}`}</span>}
            </div>;
          })}
        </div>
      </ContextMenu.Trigger>
      {error && <div role="alert" className="p-2 text-xs text-destructive">{error} <button className="underline" onClick={() => { setError(""); if (!window.ops.length) void seek(address); }}>Retry</button></div>}
    </div>
    {!onMinimap && <LiveMinimap bounds={bounds} ops={window.ops} top={top} count={Math.max(1, Math.ceil(viewport.size / height))} onSeek={(target) => { onSelect(target); void seek(target); }} />}
  </div><ContextMenu.Portal><ContextMenu.Positioner className="z-50"><ContextMenu.Popup className="min-w-52 rounded-md border bg-popover text-popover-foreground p-1 shadow-md text-xs">
    {([
      ["Function graph", "Space", () => onFunction("graph", selected)],
      ["Decompile function", "D", () => onFunction("decompiler", selected)],
      ["Open Hex View", "", () => onView("hex", selected)],
      ["Open Sections", "", () => onView("sections", selected)],
    ] as const).map(([label, shortcut, action]) => <ContextMenu.Item key={label} onClick={action} className="flex justify-between gap-6 rounded px-2 py-1.5 cursor-default data-highlighted:bg-accent outline-none">{label}<span className="text-muted-foreground">{shortcut}</span></ContextMenu.Item>)}
  </ContextMenu.Popup></ContextMenu.Positioner></ContextMenu.Portal></ContextMenu.Root>;
}
