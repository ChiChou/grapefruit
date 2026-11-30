import { createContext, useContext, type ReactNode } from "react";

export const ReflectionControls = createContext<{ navigation: ReactNode; actions: ReactNode } | null>(null);

export function ReflectionHeader({ children }: { children?: ReactNode }) {
  const controls = useContext(ReflectionControls);
  if (!children && !controls) return null;
  return <header className="flex min-h-12 shrink-0 items-center gap-2 border-b px-3 py-2">
    {controls && <div className="flex shrink-0 items-center">{controls.navigation}</div>}
    {children ?? <div className="flex-1" />}
    {controls && <div className="flex shrink-0 items-center">{controls.actions}</div>}
  </header>;
}
