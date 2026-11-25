import React, { useContext } from "react";
import type { DockviewApi, AddPanelOptions } from "dockview";

export interface DockContextType {
  api: DockviewApi | null;
  /**
   * Navigate to a session tool, or open a document in Files.
   */
  openSingletonPanel: (options: AddPanelOptions) => void;
  /**
   * Open a document in Files. Runtime inspections navigate to their tool route.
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
