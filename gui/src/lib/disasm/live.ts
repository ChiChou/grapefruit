import { useQuery } from "@tanstack/react-query";
import { Platform, Status, useSession } from "@/context/SessionContext";
import { bounds } from "./range";
import { run } from "./client";
import * as store from "./store";
import type { Analysis, Headers } from "./types";

export function useLive(address: string) {
  const session = useSession();
  const api = session.platform === Platform.Droid ? session.droid : session.fruity;
  return useQuery({
    queryKey: ["native-analysis", session.device, session.pid, session.socket?.id, address],
    enabled: !!api && session.status === Status.Ready && !!address,
    staleTime: Infinity,
    queryFn: async ({ signal }) => {
      if (!api) throw new Error("Session is not ready");
      if (!/^0x[\da-f]+$/i.test(address) || BigInt(address) > 0xffffffffffffffffn || BigInt(address) % 4n) throw new Error("Enter a four-byte-aligned ARM64 address");
      const info = await api.info.processInfo();
      if (!["arm64", "arm64e", "aarch64"].includes(info.arch)) throw new Error(`Live disassembly supports ARM64 only (${info.arch} is unsupported)`);
      const location = await api.memory.addressInfo(address);
      const data = await api.memory.dump(address, 16384);
      if (!data || data.byteLength < 4) throw new Error("Could not read instructions at this address");
      signal.throwIfAborted();
      const base = `0x${BigInt(address).toString(16)}`;
      const hash = await store.digest(data);
      const key = JSON.stringify([3, base, hash]);
      const cached = await store.read<Analysis>("analysis", key);
      const analysis = cached ?? await run<Analysis>({ mode: "analyze", data, address: base }, signal);
      signal.throwIfAborted();
      if (!cached) await store.write("analysis", key, analysis);
      const mod = location.module;
      let identity: string;
      let origin: bigint;
      let image: Headers | undefined;
      let imageError: string | undefined;
      if (mod) {
        const header = await api.memory.dump(mod.base, 65536);
        if (!header) throw new Error("Could not identify the module for annotations");
        try { image = await run<Headers>({ mode: "headers", data: header, address: mod.base }, signal); }
        catch (error) { signal.throwIfAborted(); imageError = error instanceof Error ? error.message : String(error); }
        identity = JSON.stringify([session.device, session.identifier, mod.path, image?.identity ?? await store.digest(header.slice(0, 4096))]);
        origin = BigInt(mod.base);
      } else {
        identity = JSON.stringify([session.device, session.pid, session.socket?.id, hash]);
        origin = BigInt(base);
      }
      return { analysis, data, base, identity, origin, image, imageError, module: mod, bounds: bounds(base, origin, image, location.range, data.byteLength), target: info.platform === "darwin" ? "arm64e" as const : "arm64" as const };
    },
  });
}
