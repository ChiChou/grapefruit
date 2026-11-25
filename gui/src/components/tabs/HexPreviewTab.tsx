import { useMemo, useState } from "react";
import type { IDockviewPanelProps } from "dockview";
import { useTranslation } from "react-i18next";
import { Download } from "lucide-react";
import { useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { PageCache } from "@/lib/hex-cache";
import type { ByteSource } from "@/lib/hex";
import HexView from "@/components/shared/HexView";
import { Button } from "@/components/ui/button";

export interface HexPreviewTabParams { path: string }
export function HexPreviewTab({ params }: IDockviewPanelProps<HexPreviewTabParams>) {
  const { t } = useTranslation();
  const { fruity, droid, platform, device, pid } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const fs = useMemo(() => api?.fs ?? null, [api]);
  const path = params.path;
  const query = usePlatformQuery(["hexSize", path], () => fs!.size(path));
  const size = query.data;
  const writable = usePlatformQuery(["hexWritable", path], () => fs!.access(path));
  const [revision, setRevision] = useState(0);
  const source = useMemo<ByteSource | null>(() => {
    if (size === undefined || !fs) return null;
    const cache = new PageCache(size, async (offset, length) => {
      const response = await fetch(`/api/download/${encodeURIComponent(device!)}/${pid}?path=${encodeURIComponent(path)}&revision=${revision}`, { headers: { Range: `bytes=${offset}-${offset + length - 1}` } });
      if (response.status !== 206 || response.headers.get("Content-Range") !== `bytes ${offset}-${offset + length - 1}/${size}`) {
        await response.body?.cancel();
        throw new Error(`Invalid file range: HTTP ${response.status}`);
      }
      const bytes = await response.arrayBuffer();
      if (bytes.byteLength !== length) throw new Error("Incomplete file range");
      return bytes;
    });
    return { name: path.split("/").pop() ?? path, size, read: (offset, length) => cache.read(offset, length) };
  }, [fs, path, size, device, pid, revision]);
  if (query.error) return <p role="alert" className="p-4 text-xs text-destructive">{query.error.message}</p>;
  if (!source) return <p className="p-4 text-xs text-muted-foreground">{t("loading")}</p>;
  return <div className="flex h-full flex-col"><div className="flex h-9 shrink-0 items-center gap-2 border-b px-3"><span className="min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground">{path}</span><Button variant="ghost" size="sm" nativeButton={false} render={<a href={`/api/download/${device}/${pid}?path=${encodeURIComponent(path)}`} download={source.name} />}><Download className="size-3.5" />{t("download")}</Button></div><div className="min-h-0 flex-1"><HexView key={path} source={source} onCommit={writable.data ? async (patches) => { await fs!.patch(path, source.size, patches); setRevision((value) => value + 1); } : undefined} /></div></div>;
}
