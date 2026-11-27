import { useMemo, useState } from "react";
import { Download, TriangleAlert, X } from "lucide-react";
import HexView from "@/components/shared/HexView";
import { Button } from "@/components/ui/button";
import { Platform, Status, useSession } from "@/context/SessionContext";
import type { ByteSource } from "@/lib/hex";
import type { Patch } from "@/lib/hex-edit";
import { bytes } from "@/lib/regions";

interface Region {
  base: string;
  size: number;
  protection: string;
  module?: string;
  file?: { path: string; offset: number; size: number };
}

export function MemoryRangeInspector({ region, dump, close }: { region: Region; dump: string; close(): void }) {
  const { platform, fruity, droid, status } = useSession();
  const api = platform === Platform.Fruity ? fruity : droid;
  const readable = region.protection.includes("r");
  const writable = readable && region.protection.includes("w");
  const [revision, setRevision] = useState(0);
  const source = useMemo<ByteSource | null>(() => !api || !readable ? null : ({
    name: `memory:${region.base}:${revision}`,
    size: region.size,
    read: async (offset, length) => {
      if (!Number.isSafeInteger(offset) || offset < 0 || offset >= region.size) throw new Error("Offset is outside this range");
      const size = Math.min(length, region.size - offset, 1024 * 1024);
      if (size < 1) return new Uint8Array();
      const address = `0x${(BigInt(region.base) + BigInt(offset)).toString(16)}`;
      const data = await api.memory.dump(address, size);
      if (!data) throw new Error("The target returned no bytes");
      return new Uint8Array(data);
    },
  }), [api, readable, region.base, region.size, revision]);
  const commit = async (patches: Patch[]) => {
    if (!api || !writable) throw new Error("This memory range is not writable");
    await api.memory.patch(region.base, region.size, patches);
    setRevision((value) => value + 1);
  };

  return <aside aria-label={`Memory range ${region.base}`} className="flex h-full w-[clamp(30rem,42%,54rem)] shrink-0 flex-col border-l bg-background">
    <header className="shrink-0 border-b">
      <div className="flex min-h-10 items-center gap-2 px-3 text-xs">
        <strong className="font-mono font-medium">{region.base}</strong>
        <span className="font-mono text-muted-foreground">to 0x{(BigInt(region.base) + BigInt(region.size)).toString(16)}</span>
        <span>{bytes(region.size)}</span>
        <span className="font-mono text-muted-foreground">{region.protection}</span>
        {readable && <Button nativeButton={false} render={<a href={dump} download />} size="xs" variant="ghost" className="ml-auto" title="Stream this range once without retaining it"><Download />Dump</Button>}
        <Button size="icon-xs" variant="ghost" className={readable ? "" : "ml-auto"} aria-label="Close memory inspector" onClick={close}><X /></Button>
      </div>
      <p className="truncate px-3 pb-2 font-mono text-[10px] text-muted-foreground" title={region.file?.path ?? region.module ?? "Anonymous"}>{region.file ? `${region.file.path}, offset 0x${region.file.offset.toString(16)}` : region.module ?? "Anonymous"}</p>
    </header>
    <div className="min-h-0 flex-1">
      {status !== Status.Ready ? <p role="status" className="p-4 text-xs text-muted-foreground">Target unavailable</p> : !readable ? <p className="p-4 text-xs text-muted-foreground">This range is not readable.</p> : source ? <HexView source={source} base={region.base} toolbar={writable ? <span className="flex items-center gap-1 text-[11px] text-amber-700 dark:text-amber-300" title="Live writes are non-atomic. The target may change while a commit is in progress."><TriangleAlert className="size-3" />Live write</span> : undefined} onCommit={writable ? commit : undefined} /> : <p role="status" className="p-4 text-xs text-muted-foreground">Memory API unavailable</p>}
    </div>
  </aside>;
}
