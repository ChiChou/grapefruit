import { useMemo, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import {
  AlertTriangle,
  Binary,
  ChevronsDown,
  KeyRound,
  LockKeyhole,
  ShieldAlert,
  Trash2,
} from "lucide-react";

import { CaptureToolbar, CaptureToggle } from "@/components/shared/CaptureToolbar";
import HexView from "@/components/shared/HexView";
import { Loading } from "@/components/shared/Loading";
import { LogTable } from "@/components/shared/LogTable";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Platform, Status, useSession } from "@/context/SessionContext";
import { useLogStream } from "@/hooks/useLogStream";
import { toTime } from "@/lib/format";
import { useHooks } from "@/lib/use-hooks";

import type { BaseMessage } from "@agent/common/hooks/context";

interface Entry {
  id: number;
  timestamp: Date;
  message: BaseMessage;
  data?: ArrayBuffer;
}

interface Detail {
  op?: string;
  algo?: string;
  transformation?: string;
  detailType?: string;
  len?: number;
  [key: string]: unknown;
}

const PIN = "crypto";
const reviewPattern = /(^|[^a-z0-9])(md5|sha-?1|des|3des|rc2|rc4|ecb)([^a-z0-9]|$)/i;

function extra(entry: Entry): Detail {
  return (entry.message.extra ?? {}) as Detail;
}

function algorithm(entry: Entry): string {
  const value = extra(entry);
  return value.algo ?? value.transformation ?? "";
}

function needsReview(entry: Entry): boolean {
  return reviewPattern.test(`${algorithm(entry)} ${entry.message.line ?? ""}`);
}

function decode(base64: string): ArrayBuffer {
  const binary = atob(base64);
  const value = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) value[index] = binary.charCodeAt(index);
  return value.buffer;
}

const fromRecord = (record: Record<string, unknown>, id: number): Entry => ({
  id,
  timestamp: new Date(record.timestamp as string),
  message: {
    subject: "crypto",
    category: (record.category as string) || "unknown",
    symbol: (record.symbol as string) || "unknown",
    dir: (record.direction as "enter" | "leave") || "enter",
    line: record.line as string | undefined,
    extra: record.extra as Record<string, unknown> | undefined,
    backtrace: record.backtrace as string[] | undefined,
  },
  data: record.data ? decode(record.data as string) : undefined,
});

const fromEvent = (id: number, ...args: unknown[]): Entry => ({
  id,
  timestamp: new Date(),
  message: args[0] as BaseMessage,
  data: args[1] as ArrayBuffer | undefined,
});

const columns: ColumnDef<Entry>[] = [
  {
    id: "time",
    header: "Time",
    size: 92,
    cell: ({ row }) => <span className="font-mono text-muted-foreground">{toTime(row.original.timestamp)}</span>,
  },
  {
    id: "category",
    header: "Primitive",
    size: 105,
    cell: ({ row }) => <Badge variant="outline" className="font-normal">{row.original.message.category || "unknown"}</Badge>,
  },
  {
    id: "symbol",
    header: "Operation",
    size: 260,
    cell: ({ row }) => <span className="block truncate font-mono" title={row.original.message.symbol}>{row.original.message.symbol}</span>,
  },
  {
    id: "algorithm",
    header: "Algorithm or mode",
    size: 165,
    cell: ({ row }) => <span className="block truncate font-mono text-muted-foreground" title={algorithm(row.original)}>{algorithm(row.original) || "Not reported"}</span>,
  },
  {
    id: "data",
    header: "Data role",
    size: 105,
    cell: ({ row }) => {
      const detail = extra(row.original);
      return <span className="text-muted-foreground">{detail.detailType || "metadata"}</span>;
    },
  },
  {
    id: "size",
    header: "Size",
    size: 78,
    cell: ({ row }) => {
      const bytes = row.original.data?.byteLength ?? extra(row.original).len;
      return <span className="font-mono text-muted-foreground">{typeof bytes === "number" ? `${bytes} B` : ""}</span>;
    },
  },
  {
    id: "review",
    header: "Review",
    size: 78,
    cell: ({ row }) => needsReview(row.original) ? <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-300"><AlertTriangle className="size-3" />Check</span> : null,
  },
];

function Metric({ icon: Icon, label, value, detail }: { icon: typeof Binary; label: string; value: number; detail: string }) {
  return (
    <div className="flex min-w-40 items-center gap-3 border-r px-4 py-2 last:border-r-0">
      <Icon className="size-5 text-muted-foreground" />
      <div>
        <div className="text-lg font-semibold tabular-nums">{value.toLocaleString()}</div>
        <div className="text-[11px] font-medium">{label}</div>
        <div className="text-[10px] text-muted-foreground">{detail}</div>
      </div>
    </div>
  );
}

function DetailPanel({ entry }: { entry: Entry }) {
  const details = extra(entry);
  const hasData = !!entry.data;
  const hasStack = !!entry.message.backtrace?.length;
  return (
    <section aria-label="Selected cryptographic operation" className="flex h-full min-h-0 flex-col">
      <div className="shrink-0 border-b p-4">
        <div className="flex items-start gap-3">
          <LockKeyhole className="mt-0.5 size-5 shrink-0 text-muted-foreground" />
          <div className="min-w-0">
            <h2 className="break-all font-mono text-sm font-medium">{entry.message.symbol}</h2>
            <div className="mt-2 flex flex-wrap gap-1.5">
              <Badge variant="outline">{entry.message.category || "unknown"}</Badge>
              {algorithm(entry) && <Badge variant="secondary">{algorithm(entry)}</Badge>}
              {details.detailType && <Badge variant="secondary">{details.detailType}</Badge>}
              {needsReview(entry) && <Badge className="bg-amber-500/15 text-amber-700 dark:text-amber-300">Review recommended</Badge>}
            </div>
          </div>
        </div>
      </div>
      <Tabs defaultValue="details" className="flex min-h-0 flex-1 flex-col">
        <TabsList variant="line" className="mx-3 mt-2 shrink-0">
          <TabsTrigger value="details">Operation</TabsTrigger>
          {hasData && <TabsTrigger value="bytes">Captured bytes</TabsTrigger>}
          {hasStack && <TabsTrigger value="stack">Call stack</TabsTrigger>}
        </TabsList>
        <TabsContent value="details" className="min-h-0 flex-1">
          <ScrollArea className="h-full">
            <div className="space-y-4 p-4 text-xs">
              <dl className="grid grid-cols-[6.5rem_1fr] gap-x-3 gap-y-2">
                <dt className="text-muted-foreground">Observed</dt>
                <dd>{entry.timestamp.toLocaleString()}</dd>
                <dt className="text-muted-foreground">Direction</dt>
                <dd className="font-mono">{entry.message.dir}</dd>
                <dt className="text-muted-foreground">Algorithm</dt>
                <dd className="break-all font-mono">{algorithm(entry) || "Not reported"}</dd>
                <dt className="text-muted-foreground">Byte capture</dt>
                <dd>{hasData ? `${entry.data!.byteLength.toLocaleString()} bytes retained` : "Metadata only"}</dd>
              </dl>
              <div>
                <h3 className="mb-1 font-medium">Runtime context</h3>
                <pre className="whitespace-pre-wrap break-all rounded border bg-muted/20 p-2 text-[11px]">{entry.message.line || "No additional context was emitted."}</pre>
              </div>
              {Object.keys(details).length > 0 && (
                <div>
                  <h3 className="mb-1 font-medium">Structured details</h3>
                  <dl className="grid grid-cols-[minmax(6rem,auto)_1fr] gap-x-3 gap-y-1 rounded border bg-muted/20 p-2 font-mono text-[11px]">
                    {Object.entries(details).map(([key, value]) => (
                      <div key={key} className="contents"><dt className="text-muted-foreground">{key}</dt><dd className="break-all">{String(value)}</dd></div>
                    ))}
                  </dl>
                </div>
              )}
            </div>
          </ScrollArea>
        </TabsContent>
        {hasData && (
          <TabsContent value="bytes" className="min-h-0 flex-1">
            <div className="border-b bg-destructive/5 px-3 py-2 text-[11px] text-destructive">
              Sensitive capture: this payload may contain plaintext, key material, or personal data.
            </div>
            <HexView data={new Uint8Array(entry.data!)} />
          </TabsContent>
        )}
        {hasStack && (
          <TabsContent value="stack" className="min-h-0 flex-1">
            <ScrollArea className="h-full">
              <ol className="space-y-1 p-3 font-mono text-[10px]">
                {entry.message.backtrace!.map((frame, index) => (
                  <li key={`${index}-${frame}`} className="break-all rounded p-1 hover:bg-muted/50"><span className="mr-2 text-muted-foreground">#{index}</span>{frame}</li>
                ))}
              </ol>
            </ScrollArea>
          </TabsContent>
        )}
      </Tabs>
    </section>
  );
}

export function CryptoTab() {
  const { platform, status, fruity, droid, device, pid, socket } = useSession();
  const api = platform === Platform.Fruity ? fruity : droid;
  const hooks = useHooks();
  const pin = hooks.data?.pins.find((item) => item.id === PIN);
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("all");
  const [confirmRaw, setConfirmRaw] = useState(false);
  const table = useRef<HTMLDivElement>(null);

  const stream = useLogStream<Entry>({
    event: "crypto",
    path: "history/crypto",
    key: "logs",
    fromRecord,
    fromEvent,
    max: 10000,
  });
  const config = useQuery({
    queryKey: ["crypto-capture-config", device, pid, socket?.id],
    queryFn: () => api!.crypto.config(),
    enabled: !!api && status === Status.Ready,
    staleTime: Infinity,
    gcTime: 0,
  });
  const configure = useMutation({
    mutationFn: (raw: boolean) => api!.crypto.config({ raw }),
    onSuccess: (value) => config.refetch().then(() => value),
  });
  const toggle = useMutation({
    mutationFn: async (active: boolean) => {
      if (!api) return;
      try {
        const result = await api.pins.set(PIN, active);
        if (result.errors.length) throw new Error(result.errors.map((item) => item.message).join("\n"));
      } finally {
        await hooks.refetch();
      }
    },
  });

  const categories = useMemo(
    () => Array.from(new Set(stream.entries.map((entry) => entry.message.category || "unknown"))).sort(),
    [stream.entries],
  );
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return stream.entries.filter((entry) => {
      if (category !== "all" && entry.message.category !== category) return false;
      if (!query) return true;
      return `${entry.message.symbol} ${entry.message.line ?? ""} ${entry.message.category ?? ""} ${algorithm(entry)}`
        .toLowerCase()
        .includes(query);
    });
  }, [stream.entries, search, category]);
  const selected = stream.entries.find((entry) => entry.id === stream.selectedId) ?? null;
  const algorithms = new Set(stream.entries.map(algorithm).filter(Boolean)).size;
  const payloads = stream.entries.filter((entry) => entry.data).length;
  const review = stream.entries.filter(needsReview).length;
  const raw = config.data?.raw ?? false;
  const error = stream.error ?? config.error ?? configure.error ?? toggle.error ?? hooks.error;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 border-b bg-muted/10">
        <Metric icon={Binary} label="Operations" value={stream.entries.length} detail="Runtime events" />
        <Metric icon={KeyRound} label="Algorithms" value={algorithms} detail="Distinct reported choices" />
        <Metric icon={ShieldAlert} label="Review candidates" value={review} detail="Legacy or risky-looking names" />
        <Metric icon={LockKeyhole} label="Retained payloads" value={payloads} detail={raw ? "Sensitive capture enabled" : "From prior opt-in capture"} />
      </div>

      {raw && (
        <div role="status" className="flex shrink-0 items-center gap-2 border-b border-destructive/30 bg-destructive/5 px-3 py-1.5 text-xs text-destructive">
          <ShieldAlert className="size-3.5" />
          Sensitive byte capture is active for this agent session. Plaintext and key material may be retained.
          <Button variant="outline" size="xs" className="ml-auto" disabled={configure.isPending} onClick={() => configure.mutate(false)}>Return to metadata only</Button>
        </div>
      )}

      <CaptureToolbar>
        {stream.isLoading && <Loading className="p-0" />}
        <CaptureToggle
          active={pin?.active ?? null}
          busy={toggle.isPending}
          disabled={status !== Status.Ready || !api || !pin || (!pin.available && !pin.active)}
          onChange={(active) => toggle.mutate(active)}
        />
        <span className="text-xs text-muted-foreground">{pin?.active ? "Monitoring cryptographic operations" : "Capture stopped"}</span>
        <Button
          variant={raw ? "destructive" : "outline"}
          size="xs"
          disabled={!api || status !== Status.Ready || configure.isPending || config.isLoading}
          onClick={() => raw ? configure.mutate(false) : setConfirmRaw(true)}
        >
          <ShieldAlert />{raw ? "Sensitive bytes on" : "Metadata only"}
        </Button>
        <Input
          data-search
          aria-label="Filter cryptographic operations"
          placeholder="Operation, algorithm, or context"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          className="h-7 min-w-44 max-w-sm flex-1 text-xs"
        />
        <select aria-label="Cryptographic primitive" className="h-7 rounded border bg-background px-2 text-xs" value={category} onChange={(event) => setCategory(event.target.value)}>
          <option value="all">All primitives</option>
          {categories.map((item) => <option key={item} value={item}>{item}</option>)}
        </select>
        <span className="ml-auto text-xs tabular-nums text-muted-foreground">{filtered.length.toLocaleString()} of {stream.entries.length.toLocaleString()}</span>
        <Button variant="ghost" size="icon-xs" aria-label="Scroll to latest operation" title="Scroll to latest operation" onClick={() => table.current?.scrollTo({ top: table.current.scrollHeight, behavior: "smooth" })}><ChevronsDown /></Button>
        <Button variant="ghost" size="icon-xs" aria-label="Clear cryptographic history" title="Clear cryptographic history" disabled={!stream.entries.length || stream.clearMutation.isPending} onClick={stream.clear}><Trash2 /></Button>
      </CaptureToolbar>

      {error && <p role="alert" className="shrink-0 border-b px-3 py-2 text-xs text-destructive">{error.message}</p>}

      <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1" autoSaveId="crypto-operations-split">
        <ResizablePanel defaultSize={selected ? "64%" : "100%"} minSize="35%">
          <div className="flex h-full min-h-0 flex-col">
            {filtered.length ? (
              <LogTable data={filtered} columns={columns} selectedId={stream.selectedId} onSelect={stream.setSelectedId} scrollRef={table} />
            ) : (
              <div className="grid flex-1 place-items-center p-6 text-center">
                <div>
                  <LockKeyhole className="mx-auto mb-2 size-6 text-muted-foreground" />
                  <p className="text-sm font-medium">No matching cryptographic operations</p>
                  <p className="mt-1 max-w-sm text-xs text-muted-foreground">Start capture and exercise authentication, storage, or network features to observe the cryptographic choices they make.</p>
                </div>
              </div>
            )}
          </div>
        </ResizablePanel>
        {selected && (
          <>
            <ResizableHandle />
            <ResizablePanel defaultSize="36%" minSize="24%"><DetailPanel entry={selected} /></ResizablePanel>
          </>
        )}
      </ResizablePanelGroup>

      <AlertDialog open={confirmRaw} onOpenChange={setConfirmRaw}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Capture sensitive bytes for this session?</AlertDialogTitle>
            <AlertDialogDescription>
              This can retain plaintext, encrypted content, salts, certificates, and key material in the workspace database. Passwords are never recorded. Use it only when payload inspection is necessary, then return to metadata-only capture and clear the history when finished.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep metadata only</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                configure.mutate(true);
                setConfirmRaw(false);
              }}
            >
              Enable sensitive capture
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
