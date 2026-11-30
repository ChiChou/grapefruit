import { useEffect, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

type Props = {
  context?: ReactNode;
  search?: ReactNode;
  actions?: ReactNode;
  status?: ReactNode;
};

export function PageChrome({ context, search, actions, status }: Props) {
  const [hosts, setHosts] = useState<Record<string, HTMLElement | null>>({});
  useEffect(() => {
    setHosts({
      context: document.getElementById("page-chrome-context"),
      search: document.getElementById("page-chrome-search"),
      actions: document.getElementById("page-chrome-actions"),
      status: document.getElementById("workspace-status"),
    });
  }, []);
  return <>
    {context && hosts.context && createPortal(context, hosts.context)}
    {search && hosts.search && createPortal(search, hosts.search)}
    {actions && hosts.actions && createPortal(actions, hosts.actions)}
    {status && hosts.status && createPortal(status, hosts.status)}
  </>;
}
