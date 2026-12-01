import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { Platform, useSession } from "@/context/SessionContext";
import { lookup } from "./symbols";
import * as store from "./store";
import type { SymbolEntry } from "./types";
import type { useLive } from "./live";

export function useSymbols(live: ReturnType<typeof useLive>["data"]) {
  const session = useSession();
  const api = session.platform === Platform.Droid ? session.droid : session.fruity;
  const query = useQuery({
    queryKey: ["native-symbols", session.socket?.id, live?.identity],
    enabled: !!live?.module && !!api,
    staleTime: Infinity,
    retry: false,
    queryFn: async () => {
      const saved = await store.read<SymbolEntry[]>("symbols", live!.identity);
      if (saved) return saved;
      const origin = live!.origin;
      const raw = await api!.symbol.index(live!.module!.path);
      const entries = raw.filter((s) => BigInt(s.address) >= origin && BigInt(s.address) < origin + BigInt(live!.module!.size)).map((s) => ({ offset: (BigInt(s.address) - origin).toString(16), name: s.name, kind: s.kind, size: s.size }));
      await store.write("symbols", live!.identity, entries);
      return entries;
    },
  });
  const index = useMemo(() => lookup(query.data ?? [], live?.origin ?? 0n), [query.data, live?.origin]);
  return { ...query, index };
}
