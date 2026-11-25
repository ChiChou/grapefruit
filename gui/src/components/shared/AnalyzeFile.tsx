import { FileSearch } from "lucide-react";
import { useDock } from "@/context/DockContext";
import { Button } from "@/components/ui/button";

export function AnalyzeFile({ path, label = "Analyze file" }: { path: string; label?: string }) {
  const { openFilePanel } = useDock();
  return <Button size="sm" variant="ghost" className="shrink-0" title={path} onClick={() => openFilePanel({
    id: `analysis:${path}`, component: "hermesAnalysis", title: path.split("/").pop() || path, params: { path },
  })}><FileSearch className="size-3.5" />{label}</Button>;
}
