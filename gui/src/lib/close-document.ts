import { prepare } from "@/components/files/CloseFile";
import type { IDockviewPanel } from "dockview";
import { toast } from "sonner";
import i18n from "@/i18n";

export async function approve(element: HTMLElement | null) {
  const marker = element?.querySelector<HTMLElement>("[data-file-owner], [data-file-id]");
  const id = marker?.dataset.fileOwner ?? marker?.dataset.fileId;
  if (id) return prepare(id, document.querySelector<HTMLElement>(`[data-file-id="${CSS.escape(id)}"]`));
  return canLeave(element);
}

export function close(panel: IDockviewPanel) {
  void approve(panel.view.content.element).then((ok) => {
    if (ok) panel.api.close();
    else panel.api.setActive();
  });
}

export function canLeave(element: HTMLElement | null) {
  if (element?.querySelector('[data-unsaved="true"]')) { toast.info("Commit or revert pending changes before closing."); return false; }
  if (!element?.querySelector('[data-hex-dirty="true"]')) return true;
  toast.info(i18n.t("hex_unsaved"));
  return false;
}
