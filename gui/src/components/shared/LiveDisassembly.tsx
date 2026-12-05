import { AnalysisLoading } from "./AnalysisLoading";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLive } from "@/lib/disasm/live";
import { useSymbols } from "@/lib/disasm/use-symbols";
import { identifiers, symbolize } from "@/lib/disasm/symbols";
import { useFunction } from "@/lib/disasm/function";
import * as store from "@/lib/disasm/store";
import { graph } from "@/lib/disasm/graph";
import { hex } from "@/lib/disasm/range";
import type { Annotation, Xref } from "@/lib/disasm/types";
import { CFGView } from "./CFGView";
import { JumpLocation } from "./JumpLocation";
import { LiveLinear } from "./LiveLinear";
import { Decompiler } from "./Decompiler";
import { MemoryPreviewTab } from "../tabs/MemoryPreviewTab";
import { decompile } from "@/lib/decompiler";
import { Button } from "@/components/ui/button";
import { Platform, useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";

import { panel, labels, type View as Mode } from "@/lib/disasm/panels";
export function LiveDisassembly({ address, name, initialMode = "linear", bytes = false, panelId, selection, request }: { address: string; name?: string; initialMode?: Mode; bytes?: boolean; panelId?: string; selection?: string; request?: string }) {
  const [history, setHistory] = useState({ addresses: [address], index: 0 });
  const cursor = history.addresses[history.index];
  const query = useLive(/^0x[\da-f]+$/i.test(cursor) ? hex(BigInt(cursor) & ~3n) : cursor);
  const [jumpOpen, setJumpOpen] = useState(false);
  const [jumpKey, setJumpKey] = useState(0);
  const [mode, setMode] = useState<Mode>(initialMode);
  const [notes, setNotes] = useState<Record<string, Annotation>>({});
  const [selected, setSelected] = useState(selection ?? address);
  const [visible, setVisible] = useState(address);
  const [visibleEnd, setVisibleEnd] = useState<string>();
  const trackViewport = useCallback((first: string, last: string) => {
    setVisible(first); setVisibleEnd(last);
  }, []);
  const active = mode === "linear" && visibleEnd && (BigInt(selected) < BigInt(visible) || BigInt(selected) >= BigInt(visibleEnd)) ? visible : selected;
  const [hexAddress, setHexAddress] = useState(address);
  const [functionAddress, setFunctionAddress] = useState<string>(address);
  const [pendingView, setPendingView] = useState<"graph" | "decompiler">();
  const functionTab = initialMode === "graph" || initialMode === "decompiler";
  const [error, setError] = useState("");
  const session = useSession();
  const api = session.platform === Platform.Droid ? session.droid : session.fruity;
  const { openFilePanel, api: dock } = useDock();
  const result = query.data;
  const fn = useFunction(result, functionTab || pendingView ? functionAddress : undefined);
  const symbols = useSymbols(result);
  const decompiledNames = useRef(new Map<string, string>());
  const navigate = useCallback((target: string) => {
    setHistory((h) => h.addresses[h.index] === target ? h : { addresses: [...h.addresses.slice(0, h.index + 1), target], index: h.index + 1 });
    setSelected(target); setFunctionAddress(target); setMode(functionTab ? initialMode : "linear"); setError("");
  }, [functionTab, initialMode]);
  useEffect(() => { navigate(address); setSelected(selection ?? address); setHexAddress(address); setMode(initialMode); }, [address, initialMode, navigate, selection, request]);
  useEffect(() => {
    let active = true;
    setNotes({});
    if (result) store.annotations(result.identity).then((value) => { if (active) setNotes(value); }).catch((e) => { if (active) setError(String(e)); });
    return () => { active = false; };
  }, [result]);
  const cfg = useMemo(() => {
    if (!fn.data) return { nodes: [], edges: [] };
    const cfg = graph(fn.data.analysis);
    const ops = fn.data.analysis.ops;
    return { ...cfg, nodes: cfg.nodes.map((node) => {
      const first = ops.findIndex((op) => op.address === node.id);
      return { ...node, addresses: node.lines.map((_, i) => ops[first + i]?.address), links: node.lines.map((_, i) => ops[first + i]?.target ?? undefined), lines: node.lines.map((line, i) => { const target = ops[first + i]?.target; const name = target ? symbols.index.name(target) ?? fn.data.analysis.xrefs.find((ref) => ref.to === target)?.name : undefined; return name ? `${line} ; ${name}` : line; }) };
    }) };
  }, [fn.data, symbols.index]);
  const load = useCallback(async (signal: AbortSignal) => {
    if (!fn.data) throw new Error("No function selected");
    const names = new Map(symbols.index.exact);
    if (api) {
      const addresses = [...new Set(fn.data.analysis.xrefs.map((ref) => ref.to))];
      for (let offset = 0; offset < addresses.length; offset += 256) {
        signal.throwIfAborted();
        const refs = await api.memory.references(addresses.slice(offset, offset + 256).map((address) => ({ address })));
        for (const ref of refs) if (ref.name) names.set(ref.address, ref.name);
      }
    }
    for (const [offset, note] of Object.entries(notes)) if (note.name && result) names.set(hex(result.origin + BigInt(`0x${offset}`)), note.name);
    const code = await decompile({ data: fn.data.data, base: fn.data.base, address: fn.data.base, target: fn.data.target }, signal);
    const output = symbolize(code, names);
    decompiledNames.current = new Map([...identifiers(names)].map(([address, label]) => [label, `0x${address}`]));
    return output;
  }, [fn.data, symbols.index, notes, result, api]);
  const openFunction = (view: "graph" | "decompiler", target: string) => { setFunctionAddress(target); setPendingView(view); };
  useEffect(() => {
    if (!pendingView || !fn.data || !result) return;
    const tab = panel(result.module ?? { path: result.identity, name: "Memory" }, pendingView, fn.data.base, fn.data.name);
    openFilePanel({ ...tab, params: { ...tab.params, selection: functionAddress } });
    setPendingView(undefined);
  }, [pendingView, fn.data, result, openFilePanel, functionAddress]);
  useEffect(() => {
    if (pendingView && fn.error) { setError(fn.error.message); setPendingView(undefined); }
  }, [pendingView, fn.error]);
  useEffect(() => {
    if (functionTab && fn.data && panelId) dock?.getPanel(panelId)?.api.setTitle(`${fn.data.name}: ${labels[initialMode]}`);
  }, [functionTab, fn.data, panelId, dock, initialMode]);
  const openView = (view: "linear" | "hex" | "sections", target = selected) => {
    if (result) openFilePanel(panel(result.module ?? { path: result.identity, name: "Memory" }, view, target));
  };
  const follow = async (ref: Xref) => {
    if (!api || !result) return;
    setError("");
    try {
      const info = await api.memory.addressInfo(ref.to);
      if (!info.range) throw new Error(`Address ${ref.to} is not mapped`);
      let code = ref.kind !== "data" || info.range.protection.includes("x");
      if (ref.kind === "data" && info.module?.path === result.module?.path && result.image) {
        const section = result.image.sections.find((s) => { const at = BigInt(s.address) + result.origin - BigInt(result.image!.base); return BigInt(ref.to) >= at && BigInt(ref.to) < at + BigInt(s.size); });
        if (section) code = /(?:^|[_.])(text|stubs?|stub_helper|plt|init|fini)(?:$|[_.])/.test(section.name);
      }
      if (functionTab && code) navigate(ref.to);
      else if (code && info.module?.path === result.module?.path) navigate(ref.to);
      else openFilePanel(panel(info.module ?? { path: result.identity, name: "Memory" }, code ? "linear" : "hex", ref.to));
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  if (!address) return <div className="p-4 text-muted-foreground">Select an address to disassemble.</div>;
  if (query.error) return <div role="alert" className="p-4 text-destructive">{query.error.message}<Button onClick={() => query.refetch()}>Retry</Button></div>;
  if (!result) return <AnalysisLoading label={query.fetchStatus === "idle" ? "Waiting for the live session…" : "Loading live disassembly…"} detail={cursor} />;
  return <div className="flex flex-col h-full min-h-0" onKeyDown={(event) => {
    if (jumpOpen || (event.target as Element).closest("input, textarea, [contenteditable=true], .monaco-editor")) return;
    if (event.key.toLowerCase() === "g" && !event.ctrlKey && !event.metaKey && !event.altKey) { event.preventDefault(); event.stopPropagation(); setJumpOpen(true); return; }
    if ((event.key === "Escape" && (mode === "graph" || mode === "decompiler")) || (event.code === "Space" && mode === "graph" && !(event.target as Element).closest("button, input, textarea"))) { event.preventDefault(); event.stopPropagation(); openView("linear", selected); }
  }}>
    <div className="flex gap-1 items-center border-b px-2 py-1 shrink-0">
      <Button size="sm" variant="ghost" title="Back" aria-label="Back" disabled={history.index === 0} onClick={() => { const index = history.index - 1; setHistory({ ...history, index }); setSelected(history.addresses[index]); setFunctionAddress(history.addresses[index]); }}>←</Button>
      <Button size="sm" variant="ghost" title="Forward" aria-label="Forward" disabled={history.index === history.addresses.length - 1} onClick={() => { const index = history.index + 1; setHistory({ ...history, index }); setSelected(history.addresses[index]); setFunctionAddress(history.addresses[index]); }}>→</Button>
      <JumpLocation label={functionTab ? fn.data?.name ?? cursor : mode === "linear" ? `${visible}${symbols.index.name(visible) ? ` · ${symbols.index.name(visible)}` : visible === address && name ? ` · ${name}` : ""}` : cursor}
        address={mode === "linear" ? visible : selected} start={result.module ? BigInt(result.module.base) : BigInt(result.bounds.start)} end={result.module ? BigInt(result.module.base) + BigInt(result.module.size) : BigInt(result.bounds.end)} alignment={mode === "hex" ? 1 : 4} open={jumpOpen} onOpen={setJumpOpen}
        onJump={async (target) => {
          const info = await api!.memory.addressInfo(target);
          if (!info.range || !info.range.protection.includes("r")) throw new Error("This address is not readable in the current module.");
          if (result.module && info.module?.path !== result.module.path) throw new Error("Address is outside the current module.");
          navigate(target); setJumpKey((key) => key + 1);
          if (mode === "hex") { setHexAddress(target); setMode("hex"); }
          else if (mode === "sections") setMode("linear");
        }} />
      {mode === "linear" && <div className="ml-auto flex shrink-0 gap-1">
        <Button size="sm" variant="ghost" title="Open selected function graph (Space)" onClick={() => openFunction("graph", active)}>Graph <kbd className="ml-1 text-muted-foreground text-xs">Space</kbd></Button>
        <Button size="sm" variant="ghost" title="Decompile selected function (D)" onClick={() => openFunction("decompiler", active)}>Decompile <kbd className="ml-1 text-muted-foreground text-xs">D</kbd></Button>
      </div>}
    </div>
    {pendingView && <div className="shrink-0 border-b"><AnalysisLoading compact label={pendingView === "graph" ? "Preparing function graph…" : "Preparing decompilation…"} detail={functionAddress} /></div>}
    <div className="flex-1 min-h-0 overflow-hidden">
      {mode === "linear" && <LiveLinear key={`${result.identity}:${cursor}:${query.dataUpdatedAt}:${request ?? ""}:${jumpKey}`} address={result.base} bounds={result.bounds} selected={active} origin={result.origin} notes={notes} onComment={async (address, comment) => { const offset = (BigInt(address) - result.origin).toString(16); const note = { ...(notes[offset] ?? { name: "" }), comment }; await store.write("annotations", JSON.stringify([result.identity, offset]), note); setNotes((value) => ({ ...value, [offset]: note })); }} bytes={bytes} symbol={symbols.index.name} functions={symbols.index.functions} onViewport={trackViewport} onSelect={setSelected} onFollow={(ref) => void follow(ref)} onFunction={openFunction} onView={openView} />}
      {mode === "hex" && <MemoryPreviewTab key={hexAddress} params={{ address: hexAddress, size: 256 }} />}
      {(mode === "graph" || mode === "decompiler") && (fn.error ? <div role="alert" className="p-3 text-xs text-destructive">{fn.error.message}</div> : !fn.data ? <AnalysisLoading label="Analyzing function…" detail={functionAddress} /> : mode === "graph" ? <CFGView key={request} {...cfg} fnName={fn.data.name} onAddress={navigate} selected={selected} onSelect={setSelected} /> : <Decompiler commentKey={JSON.stringify([result.identity, (BigInt(fn.data.base) - result.origin).toString(16)])} load={load} resolveSymbol={(name) => decompiledNames.current.get(name)} onAddress={navigate} />)}
      {mode === "sections" && <div className="p-3 text-xs font-mono overflow-auto h-full">{result.image ? <>
        <p>{result.image.format} · ARM64 · loaded at {hex(result.origin)}</p>
        {result.image.identity && <p>Image ID: {result.image.identity}</p>}
        <table className="w-full text-left mt-3"><thead><tr><th>Region</th><th>Address</th><th>Size</th><th>File offset</th></tr></thead><tbody>{[...result.image.segments, ...result.image.sections].map((region, index) => <tr key={index}><td>{region.name}</td><td>{hex(result.origin + BigInt(region.address) - BigInt(result.image!.base))}</td><td>{region.size}</td><td>{hex(BigInt(region.offset))}</td></tr>)}</tbody></table>
      </> : <p>{result.imageError ?? "This address has no executable module."}</p>}</div>}
    </div>
    {error && <div role="alert" className="text-xs text-destructive p-2">{error}</div>}
  </div>;
}
