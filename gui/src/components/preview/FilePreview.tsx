import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import { useEffect, useMemo, useState } from "react";
import { parse as binaryPlist } from "@/lib/bplist";
import { parse } from "@/lib/plist";
import { formatSize } from "@/lib/explorer";
import { ImagePreview } from "./ImagePreview";
import { KtxPreview } from "./KtxPreview";
import { AudioPreview } from "./AudioPreview";
import { TextPreview } from "./TextPreview";
import { Button } from "@/components/ui/button";
import { HexPreview } from "./HexPreview";
import { PlistPreview } from "./PlistPreview";
import { download } from "../files/data";
import { FontPreview } from "./FontPreview";
import type { Source } from "@/lib/preview";
import { useQuery } from "@tanstack/react-query";

export function FilePreview({ source, toolbar, actions }: { source: Source; toolbar?: HTMLElement | null; actions?: (data: ArrayBuffer) => ReactNode }) {
  const query = useQuery({ queryKey: ["preview", source.id], queryFn: ({ signal }) => source.read(signal), gcTime: 0 });
  if (query.error) return <p role="alert" className="p-4 text-sm text-destructive">{query.error.message}</p>;
  if (!query.data) return <p role="status" className="p-4 text-sm text-muted-foreground">Loading preview…</p>;
  return <Preview key={source.id} data={query.data} name={source.name} id={source.id} toolbar={toolbar} extra={actions?.(query.data)} />;
}

export function Preview({ data, name, id, toolbar, extra }: { data: ArrayBuffer; name: string; id: string; toolbar?: HTMLElement | null; extra?: ReactNode }) {
  const [sourceText, setSourceText] = useState(false);
  const [hex, setHex] = useState(false);
  const bytes = useMemo(() => new Uint8Array(data), [data]);
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  const image = /^(png|jpe?g|gif|webp|bmp|ico|avif|heic|svg|ktx|ktx2)$/.test(ext);
  const font = /^(otf|ttf|woff2?)$/.test(ext);
  const fontSource = useMemo<Source>(() => ({ id, name, read: async () => data }), [id, name, data]);
  const audio = /^(wav|mp3|m4a|ogg|aac|flac)$/.test(ext);
  const video = /^(mp4|webm|mov)$/.test(ext);
  const text = useMemo(() => {
    if (data.byteLength > 4 * 1024 * 1024) return null;
    try {
      const encoding = bytes[0] === 255 && bytes[1] === 254 ? "utf-16le" : bytes[0] === 254 && bytes[1] === 255 ? "utf-16be" : "utf-8";
      const value = new TextDecoder(encoding, { fatal: true }).decode(bytes);
      // Reject binary control characters while allowing text whitespace.
      if (Array.from(value.slice(0, 8192)).some((c) => c.charCodeAt(0) < 32 && !"\n\r\t\f".includes(c))) return null;
      return value;
    } catch { return null; }
  }, [data, bytes]);
  const plist = useMemo(() => {
    if (new TextDecoder().decode(bytes.subarray(0, 8)) === "bplist00") { try { return { value: binaryPlist(data) }; } catch { return null; } }
    if (!text || !/<plist[\s>]/.test(text)) return null;
    try { return { value: parse(text) }; } catch { return null; }
  }, [text, bytes, data]);
  const [url, setUrl] = useState("");
  useEffect(() => {
    if (!video) return;
    const value = URL.createObjectURL(new Blob([data], { type: ext === "svg" ? "image/svg+xml" : "" })); setUrl(value);
    return () => URL.revokeObjectURL(value);
  }, [data, image, audio, video, ext]);

  const actions = <div className="flex items-center gap-1 text-xs">{extra}<span className="mr-2 text-muted-foreground">{formatSize(data.byteLength)}</span>
      {ext === "svg" && <Button size="sm" variant="ghost" aria-pressed={sourceText} onClick={() => setSourceText(!sourceText)}>Source</Button>}
      <Button size="sm" variant={hex ? "secondary" : "ghost"} aria-pressed={hex} onClick={() => setHex(!hex)}>Hex</Button>
      <Button size="sm" variant="ghost" onClick={() => download(data, name.split("/").pop()!)}>Download</Button>
</div>;
  return <section aria-label="Entry preview" className="flex h-full min-h-0 flex-col">
    {toolbar ? createPortal(actions, toolbar) : toolbar === undefined ? <header className="flex shrink-0 justify-end border-b px-3 py-1">{actions}</header> : null}
    <div className="min-h-0 flex-1">
      {hex || (!image && !audio && !video && !font && text === null && !plist) ? <HexPreview source={fontSource} /> : font ? <FontPreview source={fontSource} /> : image && !sourceText ? /^(ktx|ktx2)$/.test(ext) ? <KtxPreview source={fontSource} /> : <ImagePreview source={fontSource} /> : audio ? <AudioPreview source={fontSource} /> : video ? <video className="h-full w-full" aria-label={name} controls src={url} /> : plist ? <PlistPreview source={fontSource} /> : <TextPreview source={fontSource} onHex={() => setHex(true)} />}
    </div>
  </section>;
}
