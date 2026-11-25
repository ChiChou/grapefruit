import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { Patch } from "@/lib/hex-edit";
import HexView from "./HexView";

export function DataEditor({ raw, onCommit }: { raw: string; onCommit(patches: Patch[]): Promise<void> }) {
  const { t } = useTranslation();
  const bytes = useMemo(() => {
    try { return Uint8Array.from(atob(raw), (byte) => byte.charCodeAt(0)); }
    catch { return null; }
  }, [raw]);
  if (!bytes) return <p role="alert" className="text-xs text-destructive">{t("invalid_base64")}</p>;
  return <div className="h-80 min-w-0 border bg-background"><HexView data={bytes} onCommit={onCommit} /></div>;
}
