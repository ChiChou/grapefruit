import { useState } from "react";
import { Smartphone } from "lucide-react";
import { cn } from "@/lib/utils";

export function AppIcon({ device, identifier, className }: { device: string; identifier: string; className?: string }) {
  const src = `/api/device/${encodeURIComponent(device)}/icon/${encodeURIComponent(identifier)}`;
  const [failed, setFailed] = useState("");
  return <span aria-hidden="true" className={cn("relative inline-flex size-12 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-muted text-muted-foreground", className)}>
    <Smartphone className="size-1/2" />
    {failed !== src && <img src={src} alt="" className="absolute inset-0 size-full object-contain" onError={() => setFailed(src)} />}
  </span>;
}
