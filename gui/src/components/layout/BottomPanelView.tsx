import { toast } from "sonner";
import { useRepl } from "@/context/useRepl";
import { useEffect, useState, useRef } from "react";
import { t } from "i18next";
import { useQuery } from "@tanstack/react-query";
import {
  FileText,
  Activity,
  Anchor,
  Code2,
  ChevronDown,
  ChevronUp,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Status, Platform, useSession } from "@/context/SessionContext";

import { LogPanel, type LogViewerHandle } from "../shared/LogPanel";
import { HookResultsView } from "../shared/HookResultsView";
import { CodeScratchPadTab } from "../tabs/CodeScratchPadTab";

export function BottomPanelView({ storageKey, collapsed, onExpand, onToggle }: { storageKey: string; collapsed: boolean; onExpand: () => void; onToggle: () => void }) {
  const { focusRequest } = useRepl();
  const lastFocus = useRef(focusRequest);
  const { fruity, droid, platform, status, socket, backend, device, identifier } =
    useSession();
  const [activeTab, setActiveTab] = useState<string>(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      return saved === "repl" || saved === "console" ? "scratchpad" : saved || "logs";
    } catch {
      return "logs";
    }
  });

  const syslogRef = useRef<LogViewerHandle>(null);
  const logRef = useRef<LogViewerHandle>(null);


  const { data: syslogHistory } = useQuery<string>({
    queryKey: ["logHistory", device, identifier, "syslog"],
    queryFn: async () => {
      const res = await fetch(
        `/api/logs/${device}/${identifier}/syslog?limit=5000`,
      );
      if (!res.ok) throw new Error("Failed to load syslog history");
      return res.text();
    },
    enabled: !!device && !!identifier,
    staleTime: Infinity,
    gcTime: 0,
  });

  const { data: agentLogHistory } = useQuery<string>({
    queryKey: ["logHistory", device, identifier, "agent"],
    queryFn: async () => {
      const res = await fetch(
        `/api/logs/${device}/${identifier}/agent?limit=5000`,
      );
      if (!res.ok) throw new Error("Failed to load agent log history");
      return res.text();
    },
    enabled: !!device && !!identifier,
    staleTime: Infinity,
    gcTime: 0,
  });

  useEffect(() => {
    if (syslogHistory && syslogHistory.length > 0) {
      syslogRef.current?.append(syslogHistory);
    }
  }, [syslogHistory]);

  useEffect(() => {
    if (agentLogHistory && agentLogHistory.length > 0) {
      logRef.current?.append(agentLogHistory);
    }
  }, [agentLogHistory]);

  useEffect(() => {
    if (status !== Status.Ready) return;
    const syslogApi = platform === Platform.Droid ? droid : fruity;
    syslogApi?.syslog.start().catch(console.error);

    return () => {
      if (socket?.connected) syslogApi?.syslog.stop().catch(console.error);
    };
  }, [fruity, droid, platform, status, socket]);

  useEffect(() => {
    const handleSyslog = (message: string) => {
      syslogRef.current?.append(message);
    };
    const handleLog = (level: string, message: string) => {
      logRef.current?.append(`[${level}] ${message}`);
    };

    if (status === Status.Ready && socket) {
      socket.on("syslog", handleSyslog);
      socket.on("log", handleLog);
    }

    return () => {
      if (socket) {
        socket.off("syslog", handleSyslog);
        socket.off("log", handleLog);
      }
    };
  }, [socket, status]);

  useEffect(() => {
    localStorage.setItem(storageKey, activeTab);
  }, [activeTab, storageKey]);

  useEffect(() => {
    if (lastFocus.current === focusRequest) return;
    lastFocus.current = focusRequest;
    setActiveTab("scratchpad");
  }, [focusRequest]);

  return (
    <Tabs
      value={activeTab}
      onValueChange={(value) => { setActiveTab(value); onExpand(); }}
      className="workspace-panel h-full gap-0 flex flex-col"
    >
      <div className="native-chrome flex h-8 shrink-0 items-center border-b bg-sidebar">
      <TabsList onClick={(event) => { if ((event.target as HTMLElement).closest('[role="tab"]')) onExpand(); }} className="h-full! min-w-0 flex-1 justify-start gap-0 overflow-x-auto rounded-none bg-transparent p-0 px-2">
        <TabsTrigger
          value="logs"
          className="h-full flex-none rounded-none border-0 border-b-2 border-transparent px-3 text-xs font-normal shadow-none data-active:border-primary data-active:bg-transparent dark:data-active:bg-transparent dark:data-active:border-primary flex items-center gap-1.5"
        >
          <FileText className="h-3.5 w-3.5" />
          {t("logs")}
        </TabsTrigger>
        <TabsTrigger
          value="hooks"
          className="h-full flex-none rounded-none border-0 border-b-2 border-transparent px-3 text-xs font-normal shadow-none data-active:border-primary data-active:bg-transparent dark:data-active:bg-transparent dark:data-active:border-primary flex items-center gap-1.5"
        >
          <Anchor className="h-3.5 w-3.5" />
          {t("hook_logs")}
        </TabsTrigger>
        <TabsTrigger
          value="agent-logs"
          className="h-full flex-none rounded-none border-0 border-b-2 border-transparent px-3 text-xs font-normal shadow-none data-active:border-primary data-active:bg-transparent dark:data-active:bg-transparent dark:data-active:border-primary flex items-center gap-1.5"
        >
          <Activity className="h-3.5 w-3.5" />
          {t("agent_logs")}
        </TabsTrigger>
        <TabsTrigger
          value="scratchpad"
          className="h-full flex-none rounded-none border-0 border-b-2 border-transparent px-3 text-xs font-normal shadow-none data-active:border-primary data-active:bg-transparent dark:data-active:bg-transparent dark:data-active:border-primary flex items-center gap-1.5"
        >
          <Code2 className="h-3.5 w-3.5" />
          {t("code_scratch_pad")}
        </TabsTrigger>
      </TabsList>
      <Button variant="ghost" size="icon-xs" className="mx-1 shrink-0" aria-label={collapsed ? "Expand bottom panel" : "Collapse bottom panel"} title={collapsed ? "Expand bottom panel" : "Collapse bottom panel"} aria-expanded={!collapsed} onClick={onToggle}>{collapsed ? <ChevronUp /> : <ChevronDown />}</Button>
      </div>
      <TabsContent
        value="logs"
        className="flex-1 overflow-hidden mt-0"
        keepMounted
        hidden={collapsed || activeTab !== "logs"}
      >
        <LogPanel
          ref={syslogRef}
          downloadUrl={`/api/logs/${device}/${identifier}/syslog?download=1`}
          onClear={() => backend?.logs.clear("syslog").catch((err) => toast.error(err.message))}
        />
      </TabsContent>
      <TabsContent
        value="hooks"
        className="flex-1 overflow-hidden mt-0"
        keepMounted
        hidden={collapsed || activeTab !== "hooks"}
      >
        <HookResultsView />
      </TabsContent>
      <TabsContent
        value="agent-logs"
        className="flex-1 overflow-hidden mt-0"
        keepMounted
        hidden={collapsed || activeTab !== "agent-logs"}
      >
        <LogPanel
          ref={logRef}
          downloadUrl={`/api/logs/${device}/${identifier}/agent?download=1`}
          onClear={() => backend?.logs.clear("agent").catch((err) => toast.error(err.message))}
        />
      </TabsContent>
      <TabsContent
        value="scratchpad"
        className="flex-1 overflow-hidden mt-0"
        keepMounted
        hidden={collapsed || activeTab !== "scratchpad"}
      >
        <CodeScratchPadTab />
      </TabsContent>
    </Tabs>
  );
}
