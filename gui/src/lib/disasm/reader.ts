import { useCallback } from "react";
import { Platform, Status, useSession } from "@/context/SessionContext";
import { hex } from "./range";

export function useReader() {
  const { platform, fruity, droid, status } = useSession();
  const api = platform === Platform.Droid ? droid : fruity;
  return useCallback(async (address: string, size: number, signal: AbortSignal) => {
    if (!api || status !== Status.Ready) throw new Error("Session is not connected");
    if (!Number.isSafeInteger(size) || size < 1 || size > 1024 * 1024) throw new Error("Invalid memory window");
    const bytes = new Uint8Array(size);
    let read = 0;
    while (read < size) {
      signal.throwIfAborted();
      const part = await api.memory.dump(hex(BigInt(address) + BigInt(read)), size - read);
      if (!part || !part.byteLength || part.byteLength > size - read) throw new Error(`Could not read memory at ${hex(BigInt(address) + BigInt(read))}`);
      bytes.set(new Uint8Array(part), read);
      read += part.byteLength;
    }
    signal.throwIfAborted();
    return bytes.buffer;
  }, [api, status]);
}
