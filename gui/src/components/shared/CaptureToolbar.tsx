import type { ReactNode } from "react";
import { Loader2, Play, Square } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";

export function CaptureToolbar({ children }: { children: ReactNode }) {
  return <div role="toolbar" className="flex min-h-9 shrink-0 flex-wrap items-center gap-2 border-b bg-background px-3 py-1">{children}</div>;
}

export function CaptureToggle({ active, busy, disabled, onChange }: { active: boolean | null; busy: boolean; disabled?: boolean; onChange(active: boolean): void }) {
  const { t } = useTranslation();
  const Icon = busy ? Loader2 : active ? Square : Play;
  return <Button variant="ghost" size="sm" disabled={busy || disabled} aria-pressed={!!active} onClick={() => onChange(!active)}>
    <Icon className={`size-3.5 ${busy ? "animate-spin" : active ? "fill-destructive text-destructive" : ""}`} />
    {t(active ? "stop" : "start")}
  </Button>;
}
