import { useEffect } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { fetchFile } from "@/lib/analysis/source";

export function LegacyPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const device = params.get("device");
  const path = params.get("path");
  const identifier = params.get("identifier") ?? undefined;
  const capture = params.get("source") === "download" ? Number(params.get("id")) : undefined;
  const name = params.get("name") ?? path?.split("/").pop() ?? "file";
  const query = useQuery({
    queryKey: ["legacy-file", params.toString()],
    queryFn: ({ signal }) => fetchFile(name, { type: "session", path: path ?? undefined, capture, session: { device: device!, pid: Number(params.get("pid")), identifier, platform: params.get("platform") === "droid" ? "droid" : "fruity", mode: identifier ? "app" : "daemon", target: identifier ?? params.get("pid") ?? "", label: identifier ?? name } }, signal),
    enabled: !!device && (!!path || !!capture),
    staleTime: Infinity,
  });
  useEffect(() => { if (query.data) navigate(`/files/${query.data.id}`, { replace: true }); }, [query.data, navigate]);
  if (!device || (!path && !capture)) return <Navigate to="/files" replace />;
  if (query.error) return <p role="alert" className="p-4 text-sm text-destructive">{query.error.message}</p>;
  return <div className="flex h-full items-center justify-center"><Loader2 className="h-5 w-5 animate-spin" /></div>;
}
