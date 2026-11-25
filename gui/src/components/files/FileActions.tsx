import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ExternalLink, FileCode } from "lucide-react";
import { toast } from "sonner";
import { useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { fetchFile } from "@/lib/analysis/source";
import type { Source } from "@/lib/analysis/types";

export function useFileOpen() {
  const { device, pid, identifier, platform, mode, bundle } = useSession();
  const { openFilePanel } = useDock();
  const [busy, setBusy] = useState(false);
  async function open(name: string, origin: { path?: string; capture?: number; entry?: string }, windowed = false) {
    if (!device || !pid || !platform || !mode) return;
    const popup = windowed ? window.open("about:blank", "_blank") : null;
    if (windowed && !popup) { toast.error("Window blocked"); return; }
    if (popup) { popup.opener = null; popup.document.title = name; }
    setBusy(true);
    try {
      const source: Source = { type: "session", ...origin, session: { device, pid, identifier, platform, mode, target: mode === "app" ? bundle! : String(pid), label: bundle || identifier || String(pid) } };
      const file = await fetchFile(name, source);
      if (popup) popup.location.replace(`/files/${file.id}`);
      else openFilePanel({ id: `file-${file.id}`, component: "file", title: name, params: { id: file.id } });
    } catch (error) { popup?.close(); toast.error(String(error)); }
    finally { setBusy(false); }
  }
  return { open, busy };
}

export function FileActions({ name, path, capture }: { name: string; path?: string; capture?: number }) {
  const { t } = useTranslation();
  const { open, busy } = useFileOpen();
  return <>
    <DropdownMenuItem disabled={busy} onClick={() => void open(name, { path, capture })}><FileCode className="h-4 w-4" />{t("file_open_analysis")}</DropdownMenuItem>
    <DropdownMenuItem disabled={busy} onClick={() => void open(name, { path, capture }, true)}><ExternalLink className="h-4 w-4" />{t("file_new_window")}</DropdownMenuItem>
  </>;
}
