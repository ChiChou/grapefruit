import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Copy, PanelRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { HexViewer, type HexViewerHandle } from "./HexGrid";
import { formatByte, interpretBytes, normalizeSelection, type ByteSource, type Selection } from "@/lib/hex";
import { patches, type Draft, type Patch } from "@/lib/hex-edit";
import { HexDiff } from "./HexDiff";
import "./HexView.css";

export type Stride = 8 | 16 | 32 | 64;
type Props = { onOffset?(offset: number): void; stride?: Stride; base?: string; initialOffset?: number; toolbar?: ReactNode; onCommit?: (patches: Patch[]) => Promise<void> } & ({ data: Uint8Array; source?: never } | { source: ByteSource; data?: never });

export default function HexView({ data, source: supplied, stride = 16, base = "0", initialOffset, toolbar, onCommit, onOffset }: Props) {
  const { t } = useTranslation();
  const field = useId();
  const buffer = data?.buffer;
  const offset = data?.byteOffset ?? 0;
  const length = data?.byteLength ?? 0;
  const original = useMemo<ByteSource>(() => supplied ?? { name: t("bytes"), size: length, read: async (start, size) => new Uint8Array(buffer!, offset + start, Math.min(size, length - start)) }, [supplied, buffer, offset, length, t]);
  const [snapshot, setSnapshot] = useState<ByteSource | null>(null);
  const [draft, setDraft] = useState<Draft>(() => new Map());
  const [pending, setPending] = useState(false);
  useEffect(() => {
    if (!onCommit) { setSnapshot(null); setDraft(new Map()); }
  }, [onCommit]);
  const origin = snapshot ?? original;
  const source = useMemo<ByteSource>(() => !draft.size ? origin : { ...origin, read: async (offset, length) => {
    const bytes = (await origin.read(offset, length)).slice();
    for (const [index, value] of draft) if (index >= offset && index < offset + bytes.length) bytes[index - offset] = value.after;
    return bytes;
  } }, [origin, draft]);
  useEffect(() => {
    if (!draft.size) return;
    const unload = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = ""; };
    window.addEventListener("beforeunload", unload);
    return () => window.removeEventListener("beforeunload", unload);
  }, [draft.size]);
  const [selection, setSelection] = useState<Selection | null>(null);
  const [input, setInput] = useState("");
  const [error, setError] = useState("");
  const [inspect, setInspect] = useState<boolean | null>(null);
  const [width, setWidth] = useState(0);
  const host = useRef<HTMLDivElement>(null);
  const showInspector = inspect ?? width >= 900;
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    if (host.current) observer.observe(host.current);
    return () => observer.disconnect();
  }, []);
  const [little, setLittle] = useState(true);
  const [columns, setColumns] = useState(stride);
  const [loaded, setLoaded] = useState<{ source: ByteSource; start: number; length: number; bytes: Uint8Array } | null>(null);
  const grid = useRef<HexViewerHandle>(null);
  const range = normalizeSelection(selection);
  const start = range?.start ?? 0;
  const size = range ? Math.min(64, range.length) : 0;
  useEffect(() => { setSelection(null); setError(""); setInput(""); }, [origin]);
  useEffect(() => {
    if (initialOffset !== undefined && Number.isSafeInteger(initialOffset) && initialOffset >= 0 && initialOffset < origin.size) grid.current?.jumpToOffset(initialOffset);
  }, [origin, initialOffset]);
  useEffect(() => {
    if (!size) return;
    let cancelled = false;
    source.read(start, size).then((bytes) => { if (!cancelled) { setLoaded({ source, start, length: size, bytes }); setError(""); } }).catch((reason: unknown) => { if (!cancelled) setError(String(reason)); });
    return () => { cancelled = true; };
  }, [source, start, size]);
  const bytes = loaded?.source === source && loaded.start === start && loaded.length === size ? loaded.bytes : new Uint8Array();
  const address = (value: number) => `0x${(BigInt(base) + BigInt(value)).toString(16)}`;
  const jump = () => {
    try {
      if (!/^(?:0x[\da-f]+|\d+)$/i.test(input.trim())) throw new Error(t("hex_invalid_offset"));
      const value = BigInt(input.trim()) - BigInt(base);
      if (value < 0 || value >= source.size) throw new Error(t("hex_invalid_offset"));
      grid.current?.jumpToOffset(Number(value)); setError("");
    } catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
  };
  const copy = async () => {
    if (!range || range.length > 1048576) return;
    try { const bytes = await source.read(range.start, range.length); await navigator.clipboard.writeText(Array.from(bytes, formatByte).join(" ")); setError(""); }
    catch (reason) { setError(String(reason)); }
  };
  const discard = () => { setDraft(new Map()); setSnapshot(null); setError(""); };
  const replace = async (start: number, after: Uint8Array) => {
    if (!onCommit || !snapshot || pending) return;
    setPending(true);
    try {
      if (after.length > 65536) throw new Error(t("hex_edit_limit"));
      if (start < 0 || start + after.length > origin.size) throw new Error(t("hex_invalid_offset"));
      const before = await origin.read(start, after.length);
      if (before.length !== after.length) throw new Error(t("hex_read_incomplete"));
      const next = new Map(draft);
      after.forEach((byte, index) => {
        const offset = start + index;
        const original = next.get(offset)?.before ?? before[index];
        if (byte === original) next.delete(offset);
        else next.set(offset, { before: original, after: byte });
      });
      if (next.size > 1048576) throw new Error(t("hex_draft_limit"));
      setDraft(next); setSelection({ anchor: start, focus: start + after.length - 1 }); setError("");
    } catch (reason) { setError(String(reason instanceof Error ? reason.message : reason)); }
    finally { setPending(false); }
  };
  const editByte = (offset: number, before: number, after: number) => {
    if (!onCommit || pending || !snapshot) return;
    if (!draft.has(offset) && draft.size >= 1048576) { setError(t("hex_draft_limit")); return; }
    setDraft((current) => {
      const next = new Map(current);
      const original = next.get(offset)?.before ?? before;
      if (original === after) next.delete(offset);
      else next.set(offset, { before: original, after });
      return next;
    });
    setError("");
  };
  const commit = async () => {
    if (!onCommit || !draft.size || pending) return false;
    setPending(true);
    try { await onCommit(patches(draft)); discard(); return true; }
    catch (reason) { setError(String(reason instanceof Error ? reason.message : reason)); return false; }
    finally { setPending(false); }
  };
  useEffect(() => {
    const node = host.current;
    const save = (event: Event) => (event as CustomEvent<Promise<boolean>[]>).detail.push(commit());
    node?.addEventListener("hex:commit", save);
    node?.addEventListener("hex:discard", discard);
    return () => { node?.removeEventListener("hex:commit", save); node?.removeEventListener("hex:discard", discard); };
  });
  return <div ref={host} data-hex-dirty={draft.size ? "true" : undefined} className="flex h-full min-h-0 flex-col" onKeyDown={(event) => {
    if ((event.ctrlKey || event.metaKey) && event.code === "KeyS" && snapshot) {
      event.preventDefault(); event.stopPropagation(); void commit();
    }
    if ((event.ctrlKey || event.metaKey) && !event.altKey && event.code === "KeyC" && (event.target as HTMLElement).closest('[role="grid"]')) {
      event.preventDefault();
      event.stopPropagation();
      void copy();
    }
  }}>
    <div role="toolbar" aria-label="Hex viewer controls" className="flex flex-wrap min-h-10 shrink-0 items-center gap-2 border-b px-3 py-1">
      {toolbar}{toolbar && <span aria-hidden="true" className="h-5 border-l" />}
      <form className="contents" onSubmit={(event) => { event.preventDefault(); jump(); }}>
      <Input id={field} aria-label={t("hex_offset")} value={input} onChange={(event) => setInput(event.target.value)} placeholder={address(0)} className="h-7 w-36 font-mono text-xs" />
      <Button type="submit" size="xs" variant="ghost">{t("go")}</Button>
      </form>
      <select aria-label={t("hex_columns")} title={t("hex_columns")} className="h-7 bg-transparent text-xs text-muted-foreground" value={columns} onChange={(event) => setColumns(Number(event.target.value) as Stride)}>{[8, 16, 32, 64].map((value) => <option key={value} value={value}>{value} B</option>)}</select>
      <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted-foreground">{range ? `${address(range.start)}${range.length > 1 ? `–${address(range.end)}` : ""} / ${range.length} B` : ""}</span>
      {onCommit && !snapshot && <Button type="button" size="sm" variant="ghost" disabled={!origin.size} onClick={() => { setSnapshot(original); grid.current?.jumpToOffset(selection?.focus ?? 0); }}>{t("edit")}</Button>}
      {onCommit && snapshot && <><span className="font-mono text-[11px] text-muted-foreground" role="status">{t("hex_modified", { count: draft.size })}</span><Button type="button" size="xs" disabled={pending || !draft.size} onClick={() => void commit()}>{t("commit")}</Button><Button type="button" size="xs" variant="ghost" disabled={pending} onClick={discard}>{t("cancel")}</Button></>}
      <Button type="button" variant="ghost" size="icon-sm" aria-label={t("copy")} title={range && range.length > 1048576 ? t("hex_copy_limit") : t("copy")} disabled={!range || range.length > 1048576} onClick={() => void copy()}><Copy className="size-3.5" /></Button>
      <Button type="button" variant="ghost" size="icon-sm" aria-label={t("data_inspector")} title={t("data_inspector")} aria-pressed={showInspector} onClick={() => setInspect(!showInspector)}><PanelRight className="size-3.5" /></Button>
    </div>
    {error && <p role="alert" className="border-b px-3 py-1 text-xs text-destructive">{error}</p>}
    <div className="flex min-h-0 flex-1">
      <HexViewer key={`${source.name}:${source.size}:${base}`} ref={grid} source={origin} modified={draft} onByteChange={onCommit && snapshot && !pending ? editByte : undefined} onPasteBytes={onCommit && snapshot && !pending ? (offset, bytes) => void replace(offset, bytes) : undefined} onEditError={setError} stride={columns} base={base} selection={selection} onSelectionChange={(next) => { setSelection(next); if (next) onOffset?.(next.focus); }} />
      {showInspector && <aside aria-label={t("data_inspector")} className="w-60 max-w-[35%] shrink-0 overflow-auto border-l">
        <div className="flex h-9 items-center justify-between gap-2 border-b px-3 text-xs"><span>{t("data_inspector")}</span><select aria-label={t("byte_order")} className="bg-transparent text-xs text-muted-foreground" value={little ? "LE" : "BE"} onChange={(event) => setLittle(event.target.value === "LE")}><option>LE</option><option>BE</option></select></div>
        {range ? <dl className="text-xs">{interpretBytes(bytes, little).map((item) => <div key={item.label} className="border-b border-border/40 px-3 py-2"><dt className="text-[11px] text-muted-foreground">{item.label}</dt><dd className="mt-0.5 break-all font-mono select-text">{item.value}</dd></div>)}</dl> : <p className="px-3 py-4 text-xs text-muted-foreground">{t("hex_select_bytes")}</p>}
        {range && range.length > 64 && <p className="p-3 text-[11px] text-muted-foreground">{t("hex_preview_limit")}</p>}
      </aside>}
    </div>
    {!!draft.size && <HexDiff draft={draft} base={base} onSelect={(offset) => grid.current?.jumpToOffset(offset)} />}
  </div>;
}
