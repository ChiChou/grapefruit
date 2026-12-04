import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import type { Source } from "@/lib/preview";
import HexView from "../shared/HexView";
export function HexPreview({ source }: { source: Source }) {
  const [revision, setRevision] = useState(0);
  const query = useQuery({ queryKey: ["hex-preview", source.id, revision], queryFn: async ({ signal }) => {
    if (source.bytes) return source.bytes();
    const data = new Uint8Array(await source.read(signal));
    return { name: source.name, size: data.length, read: async (offset: number, length: number) => data.subarray(offset, offset + length) };
  }, gcTime: 0 });
  if (query.error) return <p role="alert" className="p-4 text-sm text-destructive">{query.error.message}</p>;
  if (!query.data) return <p role="status" className="p-4 text-sm">Loading bytes…</p>;
  return <HexView source={query.data} onCommit={source.patch ? async (patches) => { await source.patch!(patches); setRevision((n) => n + 1); } : undefined} />;
}
