import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ArrowUpLeft } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useDock } from "@/context/DockContext";
import * as store from "@/lib/analysis/store";
import { visit } from "@/lib/analysis/model";
import type { Location } from "@/lib/analysis/types";

export interface EvidenceSource { fileId: string; name: string; location: Location }

export function SourceLink({ source }: { source?: EvidenceSource }) {
  const { api, openFilePanel } = useDock();
  const client = useQueryClient();
  if (!source) return null;
  async function open() {
    try {
      const state = visit(await store.state(source!.fileId), source!.location);
      await store.saveState(source!.fileId, state);
      client.setQueryData(["file-state", source!.fileId], state);
      const existing = api?.panels.find((panel) => panel.params?.fileId === source!.fileId || panel.params?.id === source!.fileId);
      if (existing) { existing.api.setActive(); return; }
      openFilePanel({ id: `file:${source!.fileId}`, component: "file", title: source!.name, params: { id: source!.fileId } });
    } catch (error) { toast.error(String(error)); }
  }
  return <Button variant="ghost" size="sm" className="max-w-full min-w-0" title={`Source: ${source.name} · ${source.location.section} #${source.location.item}`} onClick={() => void open()}><ArrowUpLeft className="size-3.5 shrink-0" /><span className="truncate">{source.name} · #{source.location.item}</span></Button>;
}
