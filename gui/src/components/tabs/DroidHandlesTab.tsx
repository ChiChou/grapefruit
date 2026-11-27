import { useState } from "react";
import { useDroidQuery } from "@/lib/queries";
import { HandlesView, endpoint, type Handle } from "@/components/shared/HandlesView";

export function DroidHandlesTab() {
  const [interval, setInterval] = useState(0);
  const query = useDroidQuery(["droidHandles"], (api) => api.lsof.fds(), { refetchInterval: interval || false });
  const rows: Handle[] = (query.data ?? []).map((item) => {
    if (item.type === "file") return { fd: item.fd, type: item.type, path: item.path, details: item.path };
    return { fd: item.fd, type: item.type, details: `${endpoint(item.localIp, item.localPort)} to ${endpoint(item.remoteIp, item.remotePort)}${"state" in item ? ` / ${item.state}` : ""}` };
  });
  return <HandlesView rows={rows} loading={query.isFetching} error={query.error?.message} refresh={() => void query.refetch()} interval={interval / 1000} setInterval={(seconds) => setInterval(seconds * 1000)} />;
}
