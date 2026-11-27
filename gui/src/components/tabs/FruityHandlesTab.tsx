import { useState } from "react";
import { useFruityQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { HandlesView, endpoint, type Handle } from "@/components/shared/HandlesView";

export function FruityHandlesTab() {
  const { openSingletonPanel } = useDock();
  const [interval, setInterval] = useState(0);
  const { data: info } = useFruityQuery(["appInfo"], (api) => api.info.basics());
  const query = useFruityQuery(["handles"], (api) => api.lsof.fds(), { refetchInterval: interval || false });
  const rows: Handle[] = (query.data ?? []).map((item) => {
    const row: Handle = { fd: item.fd, type: item.type, details: "" };
    if (item.type === "vnode") {
      row.path = item.path; row.details = item.path;
      if (info && [info.home, info.path].some((root) => root && (item.path === root || item.path.startsWith(`${root}/`)))) row.open = () => openSingletonPanel({ id: "files_tab", component: "files", title: "Files", params: { path: item.path.slice(0, item.path.lastIndexOf("/")) || "/" } });
    } else if (item.type === "socket") row.details = `${item.protocol} ${endpoint(item.lip, item.lport)} to ${endpoint(item.rip, item.rport)}`;
    return row;
  });
  return <HandlesView rows={rows} loading={query.isFetching} error={query.error?.message} refresh={() => void query.refetch()} interval={interval / 1000} setInterval={(seconds) => setInterval(seconds * 1000)} />;
}
