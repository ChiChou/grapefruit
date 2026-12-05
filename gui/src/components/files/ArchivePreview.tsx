import { Opening } from "../shared/Opening";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { toast } from "sonner";
import type { Analysis, Item } from "@/lib/analysis/types";
import type { Source } from "@/lib/preview";
import { entry } from "@/lib/analysis/store";
import { Button } from "../ui/button";
import { FilePreview } from "../preview/FilePreview";

function executable(data: ArrayBuffer) {
  if (data.byteLength < 4) return false;
  const view = new DataView(data);
  const magic = view.getUint32(0);
  if ([0x7f454c46, 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe].includes(magic)) return true;
  if ([0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca].includes(magic) && data.byteLength >= 8) {
    const count = view.getUint32(4, magic === 0xbebafeca || magic === 0xbfbafeca);
    const size = magic === 0xcafebabf || magic === 0xbfbafeca ? 32 : 20;
    return count > 0 && count <= 64 && 8 + count * size <= data.byteLength;
  }
  if (magic === 0xc61fbc03) return data.byteLength >= 8 && view.getUint32(4) === 0xc103191f;
  if (view.getUint16(0) === 0x4d5a && data.byteLength >= 64) {
    const offset = view.getUint32(60, true);
    return offset <= data.byteLength - 4 && view.getUint32(offset) === 0x50450000;
  }
  return false;
}

export function ArchivePreview({ archive, analysis, item, toolbar }: { archive: string; analysis: Analysis; item: Item; toolbar?: HTMLElement | null }) {
  const source = useMemo<Source>(() => ({ id: `archive:${archive}:${item.id}`, name: item.name, read: () => analysis.extract!(item) }), [archive, analysis, item]);
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const open = async (data: ArrayBuffer) => {
    if (busy) return;
    setBusy(true);
    try { const file = await entry(archive, item.id, item.name, data); navigate(`/files/${file.id}`); }
    catch (error) { toast.error(String(error)); }
    finally { setBusy(false); }
  };
  return <Opening busy={busy}><FilePreview source={source} toolbar={toolbar} actions={(data) => executable(data) && <Button size="sm" variant="ghost" disabled={busy} onClick={() => void open(data)}>{busy ? "Opening…" : "Open in Binary Inspector"}</Button>} /></Opening>;
}
