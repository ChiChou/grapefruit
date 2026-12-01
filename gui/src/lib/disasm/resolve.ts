import { useCallback } from "react";
import { Platform, useSession } from "@/context/SessionContext";
import type { Op } from "./types";
import { run } from "./client";

export function useDecoder() {
  const session = useSession();
  const api = session.platform === Platform.Droid ? session.droid : session.fruity;
  return useCallback(async (address: string, data: ArrayBuffer, signal: AbortSignal) => {
    let ops = await run<Op[]>({ mode: "linear", address, data }, signal);
    if (!api) return ops;
    const pointers: Record<string, string> = {};
    const names = new Map<string, { name: string | null; text?: string }>();
    const resolved = new Set<string>();
    // Resolve bounded chains of read-only pointer loads, including separated
    // LDR/ADD pairs. Writable values are never propagated as constants.
    for (let pass = 0; pass < 3; pass++) {
      const requests = new Map<string, { address: string; size?: number; data?: boolean }>();
      for (const op of ops) {
        for (const ref of op.refs ?? []) if (!resolved.has(ref.to)) requests.set(ref.to, { ...requests.get(ref.to), address: ref.to, data: ref.kind === "data" });
        if (op.load && pointers[op.load.address] === undefined && !resolved.has(op.load.address)) requests.set(op.load.address, { ...op.load, data: true });
      }
      const list = [...requests.values()];
      if (!list.length) break;
      let added = false;
      for (let offset = 0; offset < Math.min(list.length, 1024); offset += 256) {
        signal.throwIfAborted();
        const values = await api.memory.references(list.slice(offset, offset + 256));
        for (const item of values) {
          resolved.add(item.address); names.set(item.address, item);
          if (item.value !== undefined) { pointers[item.address] = item.value; added = true; }
        }
      }
      if (!added) break;
      ops = await run<Op[]>({ mode: "linear", address, data, pointers }, signal);
    }
    signal.throwIfAborted();
    return ops.map((op) => ({ ...op, refs: op.refs?.map((ref) => ({ ...ref, name: names.get(ref.to)?.name ?? undefined, text: names.get(ref.to)?.text })) }));
  }, [api]);
}
