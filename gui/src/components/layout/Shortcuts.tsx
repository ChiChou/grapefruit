import { close } from "@/lib/close-document";
import { useEffect, useState } from "react";
import type { DockviewApi } from "dockview";
import { useTranslation } from "react-i18next";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useSession } from "@/context/SessionContext";
import { control } from "@/lib/workspace";

export function Shortcuts({ dock }: { dock: DockviewApi | null }) {
  const { t } = useTranslation();
  const { platform } = useSession();
  const [open, setOpen] = useState(false);
  const mod = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘" : "Ctrl";
  useEffect(() => {
    const show = () => setOpen(true);
    const key = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat) return;
      const target = event.target as HTMLElement;
      if (event.code === "KeyW" && event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey && !target.closest('[role="dialog"], [role="alertdialog"]')) {
        const panel = dock?.activePanel;
        if (!panel) return;
        event.preventDefault();
        if (!["home", "files_tab"].includes(panel.id)) close(panel);
        return;
      }
      const editing = target.closest('input, textarea, select, [contenteditable="true"], .monaco-editor');
      if (event.key === "?" && !editing && !event.metaKey && !event.ctrlKey && !event.altKey) {
        event.preventDefault(); setOpen(true); return;
      }
      if (!(event.metaKey || event.ctrlKey) || !event.altKey || event.shiftKey) return;
      const current = dock;
      switch (event.code) {
        case "KeyH": event.preventDefault(); control("hooks"); break;
        case "KeyL": if (platform === "fruity") { event.preventDefault(); control("location"); } break;
        case "PageUp":
        case "PageDown": {
          const panel = current?.activePanel;
          if (!panel) break;
          const panels = panel.api.group.panels;
          const index = panels.indexOf(panel);
          event.preventDefault();
          panels[(index + (event.code === "PageDown" ? 1 : panels.length - 1)) % panels.length].api.setActive();
          break;
        }
        case "KeyW": {
          if (!current?.activePanel) break;
          event.preventDefault();
          if (!["home", "files_tab"].includes(current.activePanel.id)) close(current.activePanel);
          break;
        }
      }
    };
    window.addEventListener("keydown", key);
    window.addEventListener("workspace:shortcuts", show);
    return () => { window.removeEventListener("keydown", key); window.removeEventListener("workspace:shortcuts", show); };
  }, [dock, platform]);
  const rows = [
    ["command_palette", `${mod} K`], ["shortcut_search", `${mod} F / /`], ["shortcut_refresh", "F5"],
    ["toggle_sidebar", `${mod} B`], ["toggle_panel", `${mod} J`],
    ["hooks", `${mod} Alt H`], ...(platform === "fruity" ? [["location", `${mod} Alt L`]] : []),
    ["shortcut_files", /Mac|iPhone|iPad/.test(navigator.platform) ? "Option W" : "Alt W"], ["shortcut_list", "Arrow Up / Down / Home / End"], ["shortcut_fold", "Arrow Left / Right"],
    ["shortcut_open", "Enter"], ["shortcut_select", "Space"], ["expand_all", `${mod} Alt Arrow Right`], ["collapse_all", `${mod} Alt Arrow Left`],
  ];
  return <Dialog open={open} onOpenChange={setOpen}><DialogContent className="max-w-md"><DialogHeader><DialogTitle>{t("shortcuts")}</DialogTitle></DialogHeader>
    <dl className="space-y-2 text-[13px]">{rows.map(([label, key]) => <div key={label} className="flex items-center justify-between gap-4"><dt>{t(label)}</dt><dd><kbd className="font-mono text-xs text-muted-foreground">{key}</kbd></dd></div>)}</dl>
  </DialogContent></Dialog>;
}
