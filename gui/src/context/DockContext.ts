import React, { useContext } from "react";
import type { DockviewApi, AddPanelOptions } from "dockview";

export interface DockContextType {
  api: DockviewApi | null;
  /**
   * Select a tool panel or focus a singleton document in the shared stage.
   */
  openSingletonPanel: (options: AddPanelOptions) => void;
  /**
   * Open a file or runtime inspection in the shared dockable document stage.
   */
  openFilePanel: (options: AddPanelOptions) => void;
  /**
   * Return Home and restore the navigation and output panel defaults.
   */
  resetLayout: () => void;
}

const defaultContext: DockContextType = {
  api: null,
  openSingletonPanel: () => {},
  openFilePanel: () => {},
  resetLayout: () => {},
};

export const DockContext = React.createContext<DockContextType>(defaultContext);

export const useDock = () => useContext(DockContext);
