import type { IDockviewPanel } from "dockview";
import { toast } from "sonner";
import i18n from "@/i18n";

export function close(panel: IDockviewPanel) {
  if (!canLeave(panel.view.content.element)) {
    panel.api.setActive();
    return;
  }
  panel.api.close();
}

export function canLeave(element: HTMLElement | null) {
  if (element?.querySelector('[data-unsaved="true"]')) { toast.info("Commit or revert pending changes before closing."); return false; }
  if (!element?.querySelector('[data-hex-dirty="true"]')) return true;
  toast.info(i18n.t("hex_unsaved"));
  return false;
}
