import { useState } from "react";
import type { ViewProps } from "@/lib/workspace";
import { Loader2 } from "lucide-react";
import HexView from "../shared/HexView";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Status, useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";

export interface MemoryPreviewTabParams {
  address?: string;
  size?: number;
}

const limit = 1024 * 1024;
function range(address: string, length: string) {
  if (!/^0x[\da-f]{1,16}$/i.test(address)) throw new Error("Enter a hexadecimal address beginning with 0x.");
  if (!/^(?:\d+|0x[\da-f]+)$/i.test(length)) throw new Error("Enter a byte length in decimal or hexadecimal.");
  const size = Number(length);
  if (!Number.isSafeInteger(size) || size < 1 || size > limit) throw new Error("Read between 1 byte and 1 MiB at a time.");
  if (BigInt(address) + BigInt(size) > BigInt("0x10000000000000000")) throw new Error("The range exceeds the address space.");
  return { address: `0x${BigInt(address).toString(16)}`, size };
}

export function MemoryPreviewTab({ params }: ViewProps<MemoryPreviewTabParams>) {
  const { status } = useSession();
  const [address, setAddress] = useState(params?.address ?? "");
  const [length, setLength] = useState(String(params?.size ?? 256));
  const [request, setRequest] = useState(() => {
    try { return params?.address && params.size ? { ...range(params.address, String(params.size)), revision: 0 } : undefined; }
    catch { return undefined; }
  });
  const [validation, setValidation] = useState("");
  const query = usePlatformQuery<ArrayBuffer | null>(
    ["memory", request?.address ?? "", String(request?.size ?? 0), String(request?.revision ?? 0)],
    (api) => api.memory.dump(request!.address, request!.size),
    { enabled: !!request, retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false },
  );
  return <div className="flex h-full min-h-0 flex-col">
    <form aria-label="Read target memory" className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1" onSubmit={(event) => {
      event.preventDefault();
      try {
        const next = range(address.trim(), length.trim());
        setValidation("");
        if (request?.address === next.address && request.size === next.size) void query.refetch();
        else setRequest({ ...next, revision: (request?.revision ?? 0) + 1 });
      } catch (error) { setValidation((error as Error).message); }
    }}>
      <Input aria-label="Memory address" placeholder="0x…" value={address} onChange={(event) => setAddress(event.target.value)} className="h-7 w-48 font-mono text-xs" spellCheck={false} />
      <label className="flex items-center gap-2 text-xs text-muted-foreground">Bytes<Input aria-label="Memory byte length" value={length} onChange={(event) => setLength(event.target.value)} className="h-7 w-24 font-mono text-xs" spellCheck={false} /></label>
      <Button size="xs" variant="secondary" type="submit" disabled={status !== Status.Ready || query.isFetching}>{query.isFetching && <Loader2 className="animate-spin" />}Read memory</Button>
      {query.data && <time className="text-[11px] text-muted-foreground" dateTime={new Date(query.dataUpdatedAt).toISOString()}>Captured {new Date(query.dataUpdatedAt).toLocaleTimeString()}</time>}
    </form>
    {validation && <p role="alert" className="border-b px-3 py-2 text-xs text-destructive">{validation}</p>}
    {query.data && request && query.data.byteLength < request.size && <p role="status" className="border-b px-3 py-2 text-xs text-muted-foreground">Read {query.data.byteLength} of {request.size} bytes; the capture ends at the readable mapping boundary.</p>}
    {query.error && <p role="alert" className="px-3 py-2 text-xs text-destructive">{query.error.message}</p>}
    <div className="min-h-0 flex-1">
      {query.data ? <HexView data={new Uint8Array(query.data)} stride={16} base={request!.address} /> : query.isFetching ? <div role="status" className="flex h-full items-center justify-center"><Loader2 className="size-4 animate-spin" /></div> : !query.error && <p className="p-4 text-xs text-muted-foreground">Enter an address and byte length to read target memory. Maximum 1 MiB per capture.</p>}
    </div>
  </div>;
}
