import { useMemo, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import {
  Activity,
  BarChart3,
  Bluetooth,
  Camera,
  ChevronsDown,
  Eye,
  Footprints,
  Gamepad2,
  Heart,
  Home,
  Image,
  MapPin,
  Mic,
  Radar,
  ShieldAlert,
  Trash2,
  Wifi,
} from "lucide-react";

import { CaptureToolbar, CaptureToggle } from "@/components/shared/CaptureToolbar";
import { Loading } from "@/components/shared/Loading";
import { LogTable } from "@/components/shared/LogTable";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { Platform, Status, useSession } from "@/context/SessionContext";
import { useLogStream } from "@/hooks/useLogStream";
import { toTime } from "@/lib/format";
import { useHooks } from "@/lib/use-hooks";

import type {
  PrivacyCategory as DroidCategory,
  PrivacyMessage as DroidMessage,
  PrivacySeverity as DroidSensitivity,
} from "@agent/droid/hooks/privacy/types";
import type {
  PrivacyCategory as FruityCategory,
  PrivacyMessage as FruityMessage,
  PrivacySeverity as FruitySensitivity,
} from "@agent/fruity/hooks/privacy/types";

type PrivacyMessage = DroidMessage | FruityMessage;
type Category = DroidCategory | FruityCategory;
type Sensitivity = DroidSensitivity | FruitySensitivity;

interface Entry {
  id: number;
  timestamp: Date;
  sensitivity: Sensitivity;
  category: Category;
  symbol: string;
  direction: string;
  line?: string;
  backtrace?: string[];
  extra?: Record<string, unknown>;
}

const PIN = "privacy";

const sensitivity: Record<
  Sensitivity,
  { label: string; className: string }
> = {
  critical: {
    label: "High",
    className: "bg-red-500/12 text-red-700 dark:text-red-300",
  },
  medium: {
    label: "Elevated",
    className: "bg-amber-500/12 text-amber-700 dark:text-amber-300",
  },
  low: {
    label: "Moderate",
    className: "bg-blue-500/12 text-blue-700 dark:text-blue-300",
  },
  informative: {
    label: "Contextual",
    className: "bg-muted text-muted-foreground",
  },
};

const icons: Record<Category, typeof Mic> = {
  microphone: Mic,
  camera: Camera,
  location: MapPin,
  health: Heart,
  photos: Image,
  motion_sensors: Activity,
  bluetooth: Bluetooth,
  wifi: Wifi,
  focus_status: Eye,
  game_center: Gamepad2,
  homekit: Home,
  safetykit: ShieldAlert,
  sensorkit: Radar,
  activity_recognition: Footprints,
  usage_stats: BarChart3,
};

const labels: Record<Category, string> = {
  microphone: "Microphone",
  camera: "Camera",
  location: "Location",
  health: "Health",
  photos: "Photos",
  motion_sensors: "Motion and sensors",
  bluetooth: "Bluetooth",
  wifi: "Wi-Fi",
  focus_status: "Focus status",
  game_center: "Game Center",
  homekit: "HomeKit",
  safetykit: "SafetyKit",
  sensorkit: "SensorKit",
  activity_recognition: "Activity recognition",
  usage_stats: "Usage statistics",
};

const fromRecord = (record: Record<string, unknown>, id: number): Entry => ({
  id,
  timestamp: new Date(record.timestamp as string),
  sensitivity: (record.severity as Sensitivity) ?? "informative",
  category: (record.category as Category) ?? "microphone",
  symbol: (record.symbol as string) ?? "",
  direction: (record.direction as string) ?? "enter",
  line: record.line as string | undefined,
  backtrace: record.backtrace as string[] | undefined,
  extra: record.extra as Record<string, unknown> | undefined,
});

const fromEvent = (id: number, ...args: unknown[]): Entry => {
  const event = args[0] as PrivacyMessage;
  return {
    id,
    timestamp: new Date(),
    sensitivity: event.severity,
    category: event.category,
    symbol: event.symbol,
    direction: event.dir,
    line: event.line,
    backtrace: event.backtrace,
    extra: event.extra,
  };
};

const columns: ColumnDef<Entry>[] = [
  {
    id: "timestamp",
    header: "Time",
    size: 92,
    cell: ({ row }) => (
      <span className="font-mono text-muted-foreground">
        {toTime(row.original.timestamp)}
      </span>
    ),
  },
  {
    id: "category",
    header: "Data surface",
    size: 155,
    cell: ({ row }) => {
      const Icon = icons[row.original.category] ?? Activity;
      return (
        <span className="flex items-center gap-2">
          <Icon className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate">{labels[row.original.category]}</span>
        </span>
      );
    },
  },
  {
    id: "sensitivity",
    header: "Sensitivity",
    size: 105,
    cell: ({ row }) => {
      const value = sensitivity[row.original.sensitivity];
      return (
        <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${value.className}`}>
          {value.label}
        </span>
      );
    },
  },
  {
    id: "symbol",
    header: "Operation",
    size: 275,
    cell: ({ row }) => (
      <span className="block truncate font-mono" title={row.original.symbol}>
        {row.original.symbol}
      </span>
    ),
  },
  {
    id: "line",
    header: "Observed context",
    size: 360,
    cell: ({ row }) => (
      <span className="block truncate text-muted-foreground" title={row.original.line}>
        {row.original.line || "No additional context"}
      </span>
    ),
  },
];

function Metric({ label, value, detail }: { label: string; value: number; detail: string }) {
  return (
    <div className="min-w-32 border-r px-4 py-2 last:border-r-0">
      <div className="text-lg font-semibold tabular-nums">{value.toLocaleString()}</div>
      <div className="text-[11px] font-medium">{label}</div>
      <div className="text-[10px] text-muted-foreground">{detail}</div>
    </div>
  );
}

export function PrivacyTab() {
  const { platform, status, fruity, droid } = useSession();
  const hooks = useHooks();
  const pin = hooks.data?.pins.find((item) => item.id === PIN);
  const agent = platform === Platform.Fruity ? fruity : droid;
  const [search, setSearch] = useState("");
  const [surface, setSurface] = useState("all");
  const [level, setLevel] = useState("all");
  const table = useRef<HTMLDivElement>(null);

  const stream = useLogStream<Entry>({
    event: "privacy",
    path: "history/privacy",
    key: "logs",
    fromRecord,
    fromEvent,
  });

  const toggle = useMutation({
    mutationFn: async (active: boolean) => {
      if (!agent) return;
      try {
        const result = await agent.pins.set(PIN, active);
        if (result.errors.length) {
          throw new Error(result.errors.map((item) => item.message).join("\n"));
        }
      } finally {
        await hooks.refetch();
      }
    },
  });

  const surfaces = useMemo(
    () => Array.from(new Set(stream.entries.map((entry) => entry.category))).sort(),
    [stream.entries],
  );
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return stream.entries.filter((entry) => {
      if (surface !== "all" && entry.category !== surface) return false;
      if (level !== "all" && entry.sensitivity !== level) return false;
      if (!query) return true;
      return `${entry.symbol} ${entry.line ?? ""} ${entry.category}`
        .toLowerCase()
        .includes(query);
    });
  }, [stream.entries, search, surface, level]);
  const selected = stream.entries.find((entry) => entry.id === stream.selectedId) ?? null;
  const high = stream.entries.filter((entry) => entry.sensitivity === "critical").length;
  const callSites = new Set(stream.entries.map((entry) => entry.symbol)).size;
  const error = stream.error ?? toggle.error ?? hooks.error;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 border-b bg-muted/10">
        <Metric label="Access events" value={stream.entries.length} detail="Recorded in this workspace" />
        <Metric label="Data surfaces" value={surfaces.length} detail="Distinct sensitive capabilities" />
        <Metric label="High sensitivity" value={high} detail="Sensitive by data category" />
        <Metric label="Call sites" value={callSites} detail="Distinct runtime operations" />
      </div>

      <CaptureToolbar>
        {stream.isLoading && <Loading className="p-0" />}
        <CaptureToggle
          active={pin?.active ?? null}
          busy={toggle.isPending}
          disabled={status !== Status.Ready || !agent || !pin || (!pin.available && !pin.active)}
          onChange={(active) => toggle.mutate(active)}
        />
        <span className="text-xs text-muted-foreground">
          {pin?.state === "mixed"
            ? `Partially active (${pin.activeCount} of ${pin.count})`
            : pin?.active
              ? `${pin.activeCount} access probes active`
              : "Capture stopped"}
        </span>
        <Input
          data-search
          aria-label="Filter sensitive data access"
          placeholder="Operation, context, or surface"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          className="h-7 min-w-44 max-w-sm flex-1 text-xs"
        />
        <select
          aria-label="Data surface"
          className="h-7 rounded border bg-background px-2 text-xs"
          value={surface}
          onChange={(event) => setSurface(event.target.value)}
        >
          <option value="all">All surfaces</option>
          {surfaces.map((item) => (
            <option key={item} value={item}>{labels[item]}</option>
          ))}
        </select>
        <select
          aria-label="Sensitivity"
          className="h-7 rounded border bg-background px-2 text-xs"
          value={level}
          onChange={(event) => setLevel(event.target.value)}
        >
          <option value="all">All sensitivity</option>
          {(Object.keys(sensitivity) as Sensitivity[]).map((item) => (
            <option key={item} value={item}>{sensitivity[item].label}</option>
          ))}
        </select>
        <span className="ml-auto text-xs tabular-nums text-muted-foreground">
          {filtered.length.toLocaleString()} of {stream.entries.length.toLocaleString()}
        </span>
        <Button
          variant="ghost"
          size="icon-xs"
          aria-label="Scroll to latest event"
          title="Scroll to latest event"
          onClick={() => table.current?.scrollTo({ top: table.current.scrollHeight, behavior: "smooth" })}
        >
          <ChevronsDown />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          aria-label="Clear access history"
          title="Clear access history"
          disabled={!stream.entries.length || stream.clearMutation.isPending}
          onClick={stream.clear}
        >
          <Trash2 />
        </Button>
      </CaptureToolbar>

      {error && <p role="alert" className="shrink-0 border-b px-3 py-2 text-xs text-destructive">{error.message}</p>}

      <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1" autoSaveId="privacy-access-split">
        <ResizablePanel defaultSize={selected ? "66%" : "100%"} minSize="35%">
          <div className="flex h-full min-h-0 flex-col">
            {filtered.length ? (
              <LogTable
                data={filtered}
                columns={columns}
                selectedId={stream.selectedId}
                onSelect={stream.setSelectedId}
                scrollRef={table}
              />
            ) : (
              <div className="grid flex-1 place-items-center p-6 text-center">
                <div>
                  <ShieldAlert className="mx-auto mb-2 size-6 text-muted-foreground" />
                  <p className="text-sm font-medium">No matching access events</p>
                  <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                    Start capture, exercise a privacy-sensitive feature in the app, then return here to inspect the runtime evidence.
                  </p>
                </div>
              </div>
            )}
          </div>
        </ResizablePanel>

        {selected && (
          <>
            <ResizableHandle />
            <ResizablePanel defaultSize="34%" minSize="22%">
              <section aria-label="Selected access event" className="h-full overflow-auto p-4 text-xs">
                <div className="flex items-start gap-3 border-b pb-3">
                  {(() => {
                    const Icon = icons[selected.category] ?? Activity;
                    return <Icon className="mt-0.5 size-5 shrink-0 text-muted-foreground" />;
                  })()}
                  <div className="min-w-0 flex-1">
                    <h2 className="font-medium">{labels[selected.category]}</h2>
                    <p className="mt-1 break-all font-mono text-muted-foreground">{selected.symbol}</p>
                  </div>
                </div>

                <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-2 border-b py-3">
                  <dt className="text-muted-foreground">Sensitivity</dt>
                  <dd><span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${sensitivity[selected.sensitivity].className}`}>{sensitivity[selected.sensitivity].label}</span></dd>
                  <dt className="text-muted-foreground">Observed</dt>
                  <dd>{selected.timestamp.toLocaleString()}</dd>
                  <dt className="text-muted-foreground">Direction</dt>
                  <dd className="font-mono">{selected.direction}</dd>
                </dl>

                <div className="space-y-4 py-3">
                  <div>
                    <h3 className="mb-1 font-medium">Runtime context</h3>
                    <p className="whitespace-pre-wrap break-all rounded border bg-muted/20 p-2 font-mono text-[11px]">
                      {selected.line || "No additional context was emitted by this operation."}
                    </p>
                  </div>
                  {selected.extra && Object.keys(selected.extra).length > 0 && (
                    <div>
                      <h3 className="mb-1 font-medium">Structured details</h3>
                      <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded border bg-muted/20 p-2 text-[11px]">{JSON.stringify(selected.extra, null, 2)}</pre>
                    </div>
                  )}
                  <div>
                    <h3 className="mb-1 font-medium">Call stack</h3>
                    {selected.backtrace?.length ? (
                      <ol className="space-y-1 rounded border bg-muted/20 p-2 font-mono text-[10px]">
                        {selected.backtrace.map((frame, index) => (
                          <li key={`${index}-${frame}`} className="break-all"><span className="mr-2 text-muted-foreground">#{index}</span>{frame}</li>
                        ))}
                      </ol>
                    ) : (
                      <p className="text-muted-foreground">No call stack was captured.</p>
                    )}
                  </div>
                </div>
              </section>
            </ResizablePanel>
          </>
        )}
      </ResizablePanelGroup>
    </div>
  );
}
