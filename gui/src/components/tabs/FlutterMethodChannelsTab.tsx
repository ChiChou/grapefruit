import { BridgeSequence } from "@/components/shared/BridgeSequence";
import { pairs } from "@/lib/bridge-sequence";
import { Loading } from "@/components/shared/Loading";
import { SourceLink, type EvidenceSource } from "@/components/shared/EvidenceSource";
import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { type ColumnDef } from "@tanstack/react-table";

import { Trash2, Play, Square, Loader2, ChevronsDown } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { LogTable } from "@/components/shared/LogTable";
import { Spinner } from "@/components/ui/spinner";
import { Status, Platform, useSession } from "@/context/SessionContext";
import { useLogStream } from "@/hooks/useLogStream";
import { toTime } from "@/lib/format";
import { usePin } from "@/lib/use-pin";

const TAP_ID = "flutter";

interface FlutterEvent {
  callId?: string;
  phase?: string;
  capturedAt?: number;
  expectsReply?: boolean;
  outcome?: string;
  type: "method" | "event" | "message";
  dir: "native" | "dart";
  channel: string;
  method?: string;
  args?: unknown;
  result?: unknown;
}

interface FlutterEntry {
  id: number;
  timestamp: Date;
  channel: string;
  method: string;
  direction: "dart" | "native";
  type: "method" | "event" | "message";
  event: FlutterEvent;
}

function toEntry(event: FlutterEvent, timestamp: Date, id: number): FlutterEntry {
  return {
    id,
    timestamp,
    channel: event.channel ?? "<unknown>",
    method: event.method ?? "-",
    direction: event.dir === "native" ? "native" : "dart",
    type: event.type ?? "method",
    event,
  };
}

function preview(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string")
    return value.length > 96 ? `${value.slice(0, 96)}...` : value;
  if (typeof value === "number" || typeof value === "boolean")
    return `${value}`;
  if (Array.isArray(value)) return `[${value.length} items]`;
  if (typeof value === "object") {
    const keys = Object.keys(value);
    if (keys.length === 0) return "{}";
    return `{${keys.slice(0, 4).join(", ")}${keys.length > 4 ? ", ..." : ""}}`;
  }
  return `${value}`;
}

function formatJson(value: unknown): string {
  if (value === undefined) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return `${value}`;
  }
}

const mapHistory = (record: Record<string, unknown>, id: number): FlutterEntry => {
  const data = record.data as Record<string, unknown> | undefined;
  const event: FlutterEvent = {
    type: (record.type as FlutterEvent["type"]) ?? "method",
    dir: (record.direction as FlutterEvent["dir"]) ?? "dart",
    channel: record.channel as string,
    ...data,
  };
  return toEntry(event, new Date(record.timestamp as string), id);
};

const mapSocket = (id: number, ...args: unknown[]): FlutterEntry =>
  toEntry(args[0] as FlutterEvent, new Date(), id);

const columns: ColumnDef<FlutterEntry>[] = [
  {
    id: "timestamp",
    header: "Time",
    size: 96,
    cell: ({ row }) => (
      <span className="font-mono text-muted-foreground">
        {toTime(row.original.timestamp)}
      </span>
    ),
  },
  {
    id: "direction",
    header: "Direction",
    size: 80,
    cell: ({ row }) => (
      <span className="text-xs text-muted-foreground">
        {row.original.direction === "dart" ? "To native" : "To Dart"}
      </span>
    ),
  },
  {
    accessorKey: "channel",
    header: "Channel",
    size: 240,
    cell: ({ getValue }) => (
      <span className="font-mono truncate" title={getValue<string>()}>
        {getValue<string>()}
      </span>
    ),
  },
  {
    accessorKey: "method",
    header: "Method",
    size: 180,
    cell: ({ getValue }) => (
      <span className="font-mono truncate" title={getValue<string>()}>
        {getValue<string>()}
      </span>
    ),
  },
  {
    id: "args",
    header: "Args",
    size: 200,
    cell: ({ row }) => {
      const text = preview(row.original.event.args);
      return (
        <span className="text-muted-foreground truncate" title={text}>
          {text || "--"}
        </span>
      );
    },
  },
];

export function FlutterMethodChannelsTab({ channel = "", source }: { channel?: string; source?: EvidenceSource } = {}) {
  const { t } = useTranslation();
  const { platform, status, device, identifier, socket, fruity, droid } = useSession();

  const api = platform === Platform.Fruity ? fruity : droid;

  const [isActive, setIsActive] = usePin(TAP_ID);
  const [searchFilter, setSearchFilter] = useState("");
  const [scope, setScope] = useState(channel);
  useEffect(() => { setScope(channel); }, [channel]);
  const [view, setView] = useState<"sequence" | "table">("sequence");
  const [showDart, setShowDart] = useState(true);
  const [showNative, setShowNative] = useState(true);
  const tableContainerRef = useRef<HTMLDivElement>(null);

  // Check if flutter is available
  const { data: flutterAvailable, isLoading: flutterLoading } = useQuery({
    queryKey: ["flutterAvailable", platform, device, identifier, socket?.id],
    queryFn: () => api!.pins.available(TAP_ID),
    enabled: status === Status.Ready && !!api,
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  });

  const {
    entries,
    selectedId,
    setSelectedId,
    clear,
    clearMutation, isLoading: historyLoading, error: historyError } = useLogStream<FlutterEntry>({
    event: "flutter",
    path: "history/flutter",
    key: "logs",
    fromRecord: mapHistory,
    fromEvent: mapSocket,
    enabled: !!flutterAvailable,
  });

  // Sync initial active state from agent
  const { data: initialActive } = useQuery({
    queryKey: ["flutterActive", platform, device, identifier, socket?.id],
    queryFn: () => api!.pins.active(TAP_ID),
    enabled: status === Status.Ready && !!api,
    gcTime: 0,
  });

  useEffect(() => {
    if (initialActive !== undefined && isActive === null)
      setIsActive(initialActive);
  }, [initialActive, isActive, setIsActive]);

  // Reset active state on session change
  useEffect(() => {
    setIsActive(null);
  }, [platform, device, identifier, setIsActive]);

  // Toggle start/stop
  const toggleMutation = useMutation({
    mutationFn: async (enable: boolean) => {
      if (!api) return;
      if (enable) {
        await api.pins.start(TAP_ID);
      } else {
        await api.pins.stop(TAP_ID);
      }
    },
    onSuccess: (_, enable) => {
      setIsActive(enable);
      window.dispatchEvent(new Event("hooks:refresh"));
    },
  });

  // Filter entries
  const filteredEntries = useMemo(() => {
    const q = searchFilter.trim().toLowerCase();
    return entries.filter((e) => {
      if (scope && e.channel !== scope) return false;
      if (e.direction === "dart" && !showDart) return false;
      if (e.direction === "native" && !showNative) return false;
      if (
        q &&
        !e.channel.toLowerCase().includes(q) &&
        !e.method.toLowerCase().includes(q)
      )
        return false;
      return true;
    });
  }, [entries, searchFilter, showDart, showNative, scope]);

  const correlations = useMemo(() => pairs(entries), [entries]);
  const selectedEntry = useMemo(
    () => filteredEntries.find((e) => e.id === selectedId) ?? null,
    [filteredEntries, selectedId],
  );

  if (flutterLoading) {
    return (
      <div className="h-full flex items-center justify-center text-muted-foreground">
        <Spinner className="mr-2" />
        {t("loading")}
      </div>
    );
  }

  if (!flutterAvailable) {
    return (
      <div className="h-full flex items-center justify-center text-sm text-muted-foreground">
        {t("flutter_not_detected")}
      </div>
    );
  }

  const notReady = status !== Status.Ready || !api;

  return (
    <ResizablePanelGroup
      orientation="horizontal"
      className="h-full"
      autoSaveId="flutter-split"
    >
      {/* Left: toolbar + event list */}
      <ResizablePanel defaultSize="65%" minSize="30%">
        <div className="h-full flex flex-col overflow-hidden">
          {/* Toolbar */}
          <div className="flex min-h-9 flex-wrap items-center gap-2 px-3 py-1 border-b shrink-0">
            {historyLoading && <Loading className="p-0" />}
            {historyError && <span role="alert" className="text-xs text-destructive">{historyError.message}</span>}
            {isActive ? (
              <Button
                variant="ghost"
                size="xs"
                className="text-destructive"
                onClick={() => toggleMutation.mutate(false)}
                disabled={notReady || toggleMutation.isPending || !api}
              >
                {toggleMutation.isPending ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Square className="w-3.5 h-3.5" />
                )}
                Stop
              </Button>
            ) : (
              <Button
                variant="ghost"
                size="xs"
                className="text-emerald-600"
                onClick={() => toggleMutation.mutate(true)}
                disabled={notReady || toggleMutation.isPending || !api}
              >
                {toggleMutation.isPending ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Play className="w-3.5 h-3.5" />
                )}
                Start
              </Button>
            )}
            <div className="flex items-center" role="tablist" aria-label="Traffic view">{(["sequence", "table"] as const).map((mode) => <button key={mode} role="tab" aria-selected={view === mode} className={`border-b-2 px-2 py-1 text-xs capitalize ${view === mode ? "border-primary" : "border-transparent text-muted-foreground"}`} onClick={() => setView(mode)}>{mode}</button>)}</div>
            <Input
              data-search
              aria-label={t("runtime_search_traffic")}
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              placeholder={t("search")}
              className="h-7 min-w-20 max-w-xs flex-1 text-xs"
            />
            <label className="flex items-center gap-1.5 text-xs shrink-0">
              <Checkbox checked={showDart} onCheckedChange={setShowDart} />
              {"To native"}
            </label>
            <label className="flex items-center gap-1.5 text-xs shrink-0">
              <Checkbox checked={showNative} onCheckedChange={setShowNative} />
              {"To Dart"}
            </label>
            {scope && <><span className="min-w-0 max-w-40 truncate font-mono text-xs" title={scope}>{scope}</span><Button size="xs" variant="ghost" onClick={() => setScope("")}>All channels</Button></>}<SourceLink source={source} />
            <span className="text-xs text-muted-foreground ml-auto">
              {filteredEntries.length} event
              {filteredEntries.length !== 1 ? "s" : ""}
            </span>
            <Button aria-label="Scroll to latest" title="Scroll to latest"
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() =>
                tableContainerRef.current?.scrollTo({
                  top: tableContainerRef.current.scrollHeight,
                  behavior: "smooth",
                })
              }
            >
              <ChevronsDown className="w-4 h-4" />
            </Button>
            <Button aria-label="Clear captured events" title="Clear captured events"
              variant="ghost"
              size="icon"
              className="h-8 w-8 text-red-500 hover:text-red-600 hover:bg-red-100 dark:hover:bg-red-950/30"
              onClick={clear}
              disabled={clearMutation.isPending || entries.length === 0}
            >
              <Trash2 className="w-4 h-4" />
            </Button>
          </div>


          {/* Virtualized table */}
          {view === "sequence" ? <BridgeSequence entries={filteredEntries} selected={selectedId} select={setSelectedId} scrollRef={tableContainerRef} /> : <LogTable
            data={filteredEntries}
            columns={columns}
            selectedId={selectedId}
            onSelect={setSelectedId}
            scrollRef={tableContainerRef}
          />}
        </div>
      </ResizablePanel>

      {selectedEntry && (
        <>
          <ResizableHandle />
          <ResizablePanel defaultSize="35%" minSize="15%">
            <div className="h-full overflow-auto p-3 text-xs">
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2"><span className="text-muted-foreground">{selectedEntry.event.phase ?? "Uncorrelated message"}{selectedEntry.event.outcome ? ` / ${selectedEntry.event.outcome}` : ""}</span><Button size="xs" variant="ghost" className="ml-auto" onClick={() => setSelectedId(null)}>Close</Button></div>
                {correlations.has(selectedEntry.id) ? <Button size="xs" variant="secondary" onClick={() => { setSearchFilter(""); setShowDart(true); setShowNative(true); setSelectedId(correlations.get(selectedEntry.id)!.peer); }}>{correlations.get(selectedEntry.id)!.elapsed} ms / Related {selectedEntry.event.phase === "result" ? "request" : "result"}</Button> : <p className="text-muted-foreground">{selectedEntry.event.expectsReply === false ? "No reply requested" : "No confirmed pair in captured history"}</p>}
                <div className="space-y-1">
                  <div>
                    <span className="text-muted-foreground">{t("time")}: </span>
                    {toTime(selectedEntry.timestamp)}
                  </div>
                  <div>
                    <span className="text-muted-foreground">
                      {t("flutter_channel")}:{" "}
                    </span>
                    {selectedEntry.channel}
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t("method")}: </span>
                    {selectedEntry.method}
                  </div>
                  <div>
                    <span className="text-muted-foreground">
                      {t("hook_direction")}:{" "}
                    </span>
                    {selectedEntry.direction === "dart"
                      ? "To native"
                      : "To Dart"}
                  </div>
                </div>

                <div>
                  <div className="text-muted-foreground mb-1">args</div>
                  <pre className="rounded border bg-muted/20 p-2 overflow-auto max-h-40 whitespace-pre-wrap break-all">
                    {formatJson(selectedEntry.event.args) || "-"}
                  </pre>
                </div>

                <div>
                  <div className="text-muted-foreground mb-1">result</div>
                  <pre className="rounded border bg-muted/20 p-2 overflow-auto max-h-40 whitespace-pre-wrap break-all">
                    {formatJson(selectedEntry.event.result) || "-"}
                  </pre>
                </div>
              </div>
            </div>
          </ResizablePanel>
        </>
      )}
    </ResizablePanelGroup>
  );
}
