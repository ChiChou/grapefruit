import { createContext, useContext, type ReactNode } from "react";
import { createPortal } from "react-dom";

export const ControlsTarget = createContext<HTMLElement | null>(null);

export function TableControls({ children }: { children: ReactNode }) {
  const target = useContext(ControlsTarget);
  return target
    ? createPortal(<div className="flex min-w-0 flex-1 items-center gap-3">{children}</div>, target)
    : <div className="flex min-h-10 shrink-0 items-center gap-3 border-b px-3 py-1.5">{children}</div>;
}
