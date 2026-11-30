import { createContext, useContext, type ReactNode } from "react";
import { createPortal } from "react-dom";

export const PanelActionTarget = createContext<HTMLElement | null | undefined>(undefined);

export function PanelActions({ children }: { children: ReactNode }) {
  const target = useContext(PanelActionTarget);
  return target ? createPortal(children, target) : target === undefined ? children : null;
}
