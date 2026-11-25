import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Copy, PanelRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { HexViewer, type HexViewerHandle } from "./HexGrid";
import { formatByte, interpretBytes, normalizeSelection, type ByteSource, type Selection } from "@/lib/hex";
import "./HexView.css";

export type Stride = 8 | 16 | 32 | 64;
type Props = { stride?: Stride; base?: string } & ({ data: Uint8Array; source?: never } | { source: ByteSource; data?: never });

export default function HexView({ data, source: supplied, stride = 16, base = "0" }: Props) {
  const { t } = useTranslation();
  const field = useId();
  const buffer = data?.buffer;
  const offset = data?.byteOffset ?? 0;
  const length = data?.byteLength ?? 0;
  const source = useMemo<ByteSource>(() => supplied ?? { name: t("bytes"), size: length, read: async (start, size) => new Uint8Array(buffer!, offset + start, Math.min(size, length - start)) }, [supplied, buffer, offset, length, t]);
  const [selection, setSelection] = useState<Selection | null>(null);
  const [input, setInput] = useState("");
  const [error, setError] = useState("");
  const [inspect, setInspect] = useState(true);
  const [little, setLittle] = useState(true);
  const [columns, setColumns] = useState(stride);
  const [loaded, setLoaded] = useState<{ source: ByteSource; start: number; length: number; bytes: Uint8Array } | null>(null);
  const grid = useRef<HexViewerHandle>(null);
  const range = normalizeSelection(selection);
  const start = range?.start ?? 0;
  const size = range ? Math.min(64, range.length) : 0;
  useEffect(() => { setSelection(null); setError(""); setInput(""); }, [source]);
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
  return <div className="flex h-full min-h-0 flex-col" onKeyDown={(event) => {
    if ((event.ctrlKey || event.metaKey) && !event.altKey && event.code === "KeyC" && (event.target as HTMLElement).closest('[role="grid"]')) {
      event.preventDefault();
      event.stopPropagation();
      void copy();
    }
  }}>
    <form className="flex min-h-10 shrink-0 items-center gap-2 border-b px-3 py-1" onSubmit={(event) => { event.preventDefault(); jump(); }}>
      <label className="text-xs text-muted-foreground" htmlFor={field}>{t("hex_offset")}</label>
      <Input id={field} aria-label={t("hex_offset")} value={input} onChange={(event) => setInput(event.target.value)} placeholder={address(0)} className="h-7 w-36 font-mono text-xs" />
      <Button type="submit" size="sm" variant="ghost">{t("go")}</Button>
      <select aria-label={t("hex_columns")} title={t("hex_columns")} className="h-7 bg-transparent text-xs text-muted-foreground" value={columns} onChange={(event) => setColumns(Number(event.target.value) as Stride)}>{[8, 16, 32, 64].map((value) => <option key={value} value={value}>{value} B</option>)}</select>
      <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted-foreground">{range ? `${address(range.start)}${range.length > 1 ? `–${address(range.end)}` : ""} · ${range.length} B` : ""}</span>
      <Button type="button" variant="ghost" size="icon-sm" aria-label={t("copy")} title={range && range.length > 1048576 ? t("hex_copy_limit") : t("copy")} disabled={!range || range.length > 1048576} onClick={() => void copy()}><Copy className="size-3.5" /></Button>
      <Button type="button" variant="ghost" size="icon-sm" aria-label={t("data_inspector")} title={t("data_inspector")} aria-pressed={inspect} onClick={() => setInspect(!inspect)}><PanelRight className="size-3.5" /></Button>
    </form>
    {error && <p role="alert" className="border-b px-3 py-1 text-xs text-destructive">{error}</p>}
    <div className="flex min-h-0 flex-1">
      <HexViewer key={`${source.name}:${source.size}:${base}`} ref={grid} source={source} stride={columns} base={base} selection={selection} onSelectionChange={setSelection} />
      {inspect && <aside aria-label={t("data_inspector")} className="w-60 max-w-[35%] shrink-0 overflow-auto border-l">
        <div className="flex h-9 items-center justify-between gap-2 border-b px-3 text-xs"><span>{t("data_inspector")}</span><select aria-label={t("byte_order")} className="bg-transparent text-xs text-muted-foreground" value={little ? "LE" : "BE"} onChange={(event) => setLittle(event.target.value === "LE")}><option>LE</option><option>BE</option></select></div>
        {range ? <dl className="text-xs">{interpretBytes(bytes, little).map((item) => <div key={item.label} className="border-b border-border/40 px-3 py-2"><dt className="text-[11px] text-muted-foreground">{item.label}</dt><dd className="mt-0.5 break-all font-mono select-text">{item.value}</dd></div>)}</dl> : <p className="px-3 py-4 text-xs text-muted-foreground">{t("hex_select_bytes")}</p>}
        {range && range.length > 64 && <p className="p-3 text-[11px] text-muted-foreground">{t("hex_preview_limit")}</p>}
      </aside>}
    </div>
  </div>;
}
