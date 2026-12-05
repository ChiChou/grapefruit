import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import type { IDockviewPanelProps } from "dockview";
import { Loader2 } from "lucide-react";
import { useSession } from "@/context/SessionContext";
import { fetchFile } from "@/lib/analysis/source";
import { FileWorkspace } from "./FileWorkspace";

export interface RemoteParams { path?: string; apk?: string; entry?: string; fileId?: string; entryId?: number; filename?: string }

export function RemoteFileTab({ params, api }: IDockviewPanelProps<RemoteParams>) {
  const { device, pid, identifier, platform, mode, bundle } = useSession();
  const name = params.filename ?? (params.entry ?? params.path ?? "file").split("/").pop()!;
  const query = useQuery({
    queryKey: ["file-transfer", device, pid, params.path, params.apk, params.entry, params.entryId],
    queryFn: ({ signal }) => fetchFile(name, { type: "session", path: params.path ?? params.apk, entry: params.entry, capture: params.entryId, session: { device: device!, pid: pid!, identifier, platform: platform!, mode: mode!, target: mode === "app" ? bundle! : String(pid), label: bundle || identifier || String(pid) } }, signal),
    enabled: !params.fileId && !!device && !!pid && !!platform && !!mode,
    staleTime: Infinity,
  });
  const id = params.fileId ?? query.data?.id;
  useEffect(() => { if (query.data && !params.fileId) api.updateParameters({ fileId: query.data.id }); }, [query.data, params.fileId, api]);
  if (query.error && !id) return <p role="alert" className="p-4 text-sm text-destructive">{query.error.message}</p>;
  if (!id) return <div className="flex h-full items-center justify-center"><Loader2 className="h-4 w-4 animate-spin" /></div>;
  return <FileWorkspace key={id} id={id} host={api} embedded onOpen={(fileId, name) => { api.updateParameters({ fileId }); api.setTitle(name); }} />;
}
