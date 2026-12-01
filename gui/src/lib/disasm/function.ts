import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Platform, useSession } from "@/context/SessionContext";
import { useDecoder } from "./resolve";
import { useReader } from "./reader";
import { run } from "./client";
import { hex } from "./range";
import type { Analysis } from "./types";
import type { useLive } from "./live";

type Live = NonNullable<ReturnType<typeof useLive>["data"]>;

export function useFunction(live: Live | undefined, address: string | undefined) {
  const session = useSession();
  const api = session.platform === Platform.Droid ? session.droid : session.fruity;
  const read = useReader();
  const decode = useDecoder();
  const client = useQueryClient();
  return useQuery({
    queryKey: ["native-function", session.socket?.id, live?.identity, address],
    enabled: !!live && !!address && !!api,
    retry: false,
    queryFn: async ({ signal }) => {
      if (!live || !address || !api) throw new Error("No function selected");
      const entries = await client.fetchQuery({
        queryKey: ["native-function-starts", session.socket?.id, live.identity, live.origin.toString()],
        staleTime: Infinity,
        queryFn: async ({ signal }) => {
          const table = live.image?.functions;
          if (table && table.size > 0) {
            const segment = live.image!.segments.find((s) => table.offset >= s.offset && table.offset + table.size <= s.offset + s.file_size);
            if (!segment) throw new Error("Function table is outside mapped segments");
            const at = live.origin + BigInt(segment.address) - BigInt(live.image!.base) + BigInt(table.offset - segment.offset);
            const data = await read(hex(at), table.size, signal);
            const starts = await run<string[]>({ mode: "starts", address: hex(live.origin), data }, signal);
            return starts.map((address) => ({ address, size: 0, name: "" }));
          }
          if (live.module) return api.symbol.functions(live.module.path);
          return [];
        },
      });
      signal.throwIfAborted();
      const pc = BigInt(address);
      const sorted = entries.filter((entry) => BigInt(entry.address) >= BigInt(live.bounds.start) && BigInt(entry.address) < BigInt(live.bounds.end)).sort((a, b) => BigInt(a.address) < BigInt(b.address) ? -1 : 1);
      let index = -1;
      for (let i = 0; i < sorted.length && BigInt(sorted[i].address) <= pc; i++) index = i;
      const entry = sorted[index];
      // A caller-supplied entry remains usable when stripped images expose no table.
      const base = entry?.address ?? (live.analysis.ops.some((op) => op.address === address) ? live.base : undefined);
      if (!base) throw new Error(`No function boundary found for ${address}`);
      const next = sorted[index + 1]?.address;
      let end = next ? BigInt(next) : BigInt(live.bounds.end);
      if (entry?.size) end = end < BigInt(base) + BigInt(entry.size) ? end : BigInt(base) + BigInt(entry.size);
      if (pc >= end) throw new Error(`No function contains ${address}`);
      const bounded = !!entry && (!!next || !!entry.size);
      if (bounded && end - BigInt(base) > 1048576n) throw new Error("Function exceeds the 1 MiB analysis limit");
      const size = Number(bounded ? end - BigInt(base) : end - BigInt(base) > 65536n ? 65536n : end - BigInt(base));
      const data = await read(base, size, signal);
      // Known boundaries include blocks reached through unresolved indirect jumps.
      // Without a boundary, retain entry-based traversal rather than decoding neighbors.
      const ops = bounded ? await decode(base, data, signal) : undefined;
      const analysis: Analysis = ops ? { ops, xrefs: ops.flatMap((op) => op.refs ?? []), truncated: false } : await run<Analysis>({ mode: "analyze", address: base, data }, signal);
      const limit = BigInt(base) + BigInt(size);
      const fallsThrough = analysis.ops.some((op) => BigInt(op.address) + 4n === limit && (op.flow === "None" || op.flow.endsWith("Call") || op.conditional));
      if (!bounded && fallsThrough) throw new Error("Could not determine complete function bounds");
      if (!analysis.ops.length || !analysis.ops.some((op) => op.address === address)) throw new Error(`Instruction ${address} is outside the resolved function`);
      const used = Math.max(...analysis.ops.map((op) => Number(BigInt(op.address) + 4n - BigInt(base))));
      const refs = await api.memory.references([{ address: base }, ...[...new Set(analysis.xrefs.map((ref) => ref.to))].slice(0, 255).map((address) => ({ address }))]);
      signal.throwIfAborted();
      const names = new Map(refs.filter((ref) => ref.name).map((ref) => [ref.address, ref.name]));
      for (const ref of analysis.xrefs) ref.name = names.get(ref.to) ?? undefined;
      return { base, data: data.slice(0, used), analysis, name: names.get(base) || entry?.name || base, target: live.target };
    },
  });
}
