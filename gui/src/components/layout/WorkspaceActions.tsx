import type { IDockviewPanel } from "dockview";
import { createContext, useContext } from "react";
import { useTranslation } from "react-i18next";
import { Keyboard, Columns2, Rows2, Maximize2, Minimize2, PanelBottom, PanelLeft, RotateCcw, Search } from "lucide-react";
import { Button } from "@/components/ui/button";

interface WorkspaceActionsValue {
  maximized?: boolean;
  onMaximize?: (panel?: IDockviewPanel) => void;
  canSplit?: boolean;
  onSplit?: (position: "right" | "bottom") => void;
  sidebarVisible: boolean;
  bottomPanelVisible: boolean;
  onToggleSidebar: () => void;
  onTogglePanel: () => void;
  onOpenCommandPalette: () => void;
  onResetLayout: () => void;
}

export const WorkspaceActionsContext = createContext<WorkspaceActionsValue | null>(null);

export function WorkspaceActions({ panel, panelCount }: { panel?: IDockviewPanel; panelCount?: number } = {}) {
  const { t } = useTranslation();
  const actions = useContext(WorkspaceActionsContext);
  if (!actions) return null;
  const {
    sidebarVisible,
    bottomPanelVisible,
    onToggleSidebar,
    onTogglePanel,
    onOpenCommandPalette,
    onResetLayout,
  } = actions;
  const group = panelCount !== undefined;
  const mac = /Mac|iPhone|iPad|iPod/.test(navigator.platform);

  return (
    <div className="native-chrome flex h-full items-center gap-0.5 px-1">
      {group && actions.onSplit && <><Button variant="ghost" size="icon-xs" aria-label={t("split_right")} title={t("split_right")} disabled={!panel || (panelCount ?? 0) < 2} onClick={() => panel?.api.moveTo({ group: panel.api.group, position: "right" })}><Columns2 /></Button><Button variant="ghost" size="icon-xs" aria-label={t("split_down")} title={t("split_down")} disabled={!panel || (panelCount ?? 0) < 2} onClick={() => panel?.api.moveTo({ group: panel.api.group, position: "bottom" })}><Rows2 /></Button></>}
      {group && actions.onMaximize && <Button variant="ghost" size="icon-xs" aria-label={t(panel?.api.isMaximized() ? "restore_group" : "maximize_group")} title={t(panel?.api.isMaximized() ? "restore_group" : "maximize_group")} disabled={!panel} onClick={() => actions.onMaximize?.(panel)}>{panel?.api.isMaximized() ? <Minimize2 /> : <Maximize2 />}</Button>}
      {!group && <><Button variant="ghost" size="icon-xs" aria-label={t("shortcuts")} title={t("shortcuts")} onClick={() => window.dispatchEvent(new Event("workspace:shortcuts"))}><Keyboard className="text-muted-foreground" /></Button>
      <Button
        variant="ghost"
        size="icon-xs"
        aria-label={t("command_palette")}
        aria-keyshortcuts={mac ? "Meta+k" : "Control+k"}
        title={t("command_palette")}
        onClick={onOpenCommandPalette}
      >
        <Search className="text-muted-foreground" />
      </Button>
      <Button
        variant="ghost"
        size="icon-xs"
        aria-label={t("toggle_sidebar")}
        title={t("toggle_sidebar")}
        aria-pressed={sidebarVisible}
        aria-keyshortcuts={mac ? "Meta+b" : "Control+b"}
        onClick={onToggleSidebar}
      >
        <PanelLeft className={sidebarVisible ? "text-foreground/70" : "text-muted-foreground/60"} />
      </Button>
      <Button
        variant="ghost"
        size="icon-xs"
        aria-label={t("toggle_panel")}
        title={t("toggle_panel")}
        aria-pressed={bottomPanelVisible}
        aria-keyshortcuts={mac ? "Meta+j" : "Control+j"}
        onClick={onTogglePanel}
      >
        <PanelBottom className={bottomPanelVisible ? "text-foreground/70" : "text-muted-foreground/60"} />
      </Button>
      <Button
        variant="ghost"
        size="icon-xs"
        aria-label={t("reset_workspace")}
        title={t("reset_workspace")}
        onClick={onResetLayout}
      >
        <RotateCcw className="text-muted-foreground/60" />
      </Button></>}
    </div>
  );
}
