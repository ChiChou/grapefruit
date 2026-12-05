import { canLeave } from "@/lib/close-document";
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { IDockviewPanelProps } from "dockview";
import type { File } from "@/lib/analysis/types";

export interface ArtifactPanel {
  id: string;
  title: string;
  accent: string;
  kind: "hermes" | "elf";
  history: HTMLDivElement;
  actions: HTMLDivElement;
  sidebar: HTMLDivElement;
  stage: HTMLDivElement;
  api: IDockviewPanelProps["api"];
  close(): void;
}
const palette = ["#38bdf8", "#a78bfa", "#2dd4bf", "#fb923c", "#f472b6", "#a3e635"];
function accent(id: string) {
  let value = 0;
  for (const char of id) value = (value * 31 + char.charCodeAt(0)) >>> 0;
  return palette[value % palette.length];
}
export function useArtifactPanels() {
  const [panels, setPanels] = useState<ArtifactPanel[]>([]);
  const [active, select] = useState<string>();
  const register = useCallback((panel: ArtifactPanel) => {
    setPanels((old) => [...old.filter((p) => p.id !== panel.id), panel]);
    if (panel.api.isActive) select(panel.id);
    return () => {
      setPanels((old) => old.filter((p) => p !== panel));
      select((old) => old === panel.id ? undefined : old);
    };
  }, []);
  return useMemo(() => ({ panels, active, select, register }), [panels, active, register]);
}
export const ArtifactPanels = createContext<ReturnType<typeof useArtifactPanels> | null>(null);

export function useArtifactPanel(file: File | undefined, api?: IDockviewPanelProps["api"]) {
  const host = useContext(ArtifactPanels);
  const register = host?.register;
  const id = file?.id, title = file?.name;
  const elf = file?.kind === "native" && file.data.byteLength >= 4 && new DataView(file.data).getUint32(0) === 0x7f454c46;
  const kind = elf ? "elf" as const : "hermes" as const;
  const enabled = !!register && !!api && (file?.kind === "hermes" || elf);
  const panel = useMemo(() => {
    if (!enabled || !api || !id || !title) return undefined;
    const sidebar = document.createElement("div"), stage = document.createElement("div"), history = document.createElement("div"), actions = document.createElement("div");
    history.className = "flex h-full w-full items-center";
    actions.className = "flex h-full w-full items-center";
    sidebar.className = stage.className = "h-full min-h-0 min-w-0";
    return { id: api.id, title, kind, accent: accent(id), history, actions, sidebar, stage, api, close: () => { if (canLeave(stage)) api.close(); } };
  }, [enabled, api, id, title, kind]);
  useEffect(() => panel && register?.(panel), [panel, register]);
  return panel;
}

export function ArtifactMount({ element }: { element: HTMLElement }) {
  const mount = useCallback((node: HTMLDivElement | null) => {
    if (node) node.appendChild(element);
    return () => element.remove();
  }, [element]);
  return <div ref={mount} className="h-full min-h-0 min-w-0" />;
}
