import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { fetchFile } from "@/lib/analysis/source";
import type { Source } from "@/lib/analysis/types";

export function useFileOpen() {
  const { device, pid, identifier, platform, mode, bundle } = useSession();
  const { openFilePanel } = useDock();
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  async function open(name: string, origin: { path?: string; capture?: number; entry?: string }, windowed = false) {
    if (pending.current || !device || !pid || !platform || !mode) return;
    const popup = windowed ? window.open("about:blank", "_blank") : null;
    if (windowed && !popup) { toast.error("Window blocked"); return; }
    if (popup) { popup.opener = null; popup.document.title = name; }
    pending.current = true;
    setBusy(true);
    try {
      const source: Source = { type: "session", ...origin, session: { device, pid, identifier, platform, mode, target: mode === "app" ? bundle! : String(pid), label: bundle || identifier || String(pid) } };
      const file = await fetchFile(name, source);
      if (popup) popup.location.replace(`/files/${file.id}`);
      else openFilePanel({ id: `file-${file.id}`, component: "file", title: name, params: { id: file.id } });
    } catch (error) { popup?.close(); toast.error(String(error)); }
    finally { pending.current = false; setBusy(false); }
  }
  return { open, busy };
}

export function FileActions({ name, path, capture }: { name: string; path?: string; capture?: number }) {
  const { t } = useTranslation();
  const { open, busy } = useFileOpen();
  return <>
    <DropdownMenuItem disabled={busy} onClick={() => void open(name, { path, capture })}>{t("file_analyze")}</DropdownMenuItem>
    <DropdownMenuItem disabled={busy} onClick={() => void open(name, { path, capture }, true)}>{t("file_analyze_new_window")}</DropdownMenuItem>
  </>;
}
