import { useMemo } from "react";
import { useSession } from "@/context/SessionContext";
import { PageCache } from "@/lib/hex-cache";
import type { Source } from "@/lib/preview";

export function useFile(path: string, writable = false): Source {
  const { device, pid, platform, fruity, droid } = useSession();
  const fs = platform === "droid" ? droid?.fs : fruity?.fs;
  return useMemo(() => {
    const url = `/api/download/${encodeURIComponent(device ?? "")}/${pid}?path=${encodeURIComponent(path)}`;
    const name = path.split("/").pop() ?? path;
    return {
      id: `${device}:${pid}:${path}`, name, url,
      async read(signal?: AbortSignal, limit = 256 * 1024 * 1024) {
        if (!device || pid == null) throw new Error("No session available");
        const response = await fetch(url, { signal });
        if (!response.ok) throw new Error(`Unable to read file (${response.status})`);
        const reader = response.body?.getReader();
        if (!reader) throw new Error("Empty file response");
        const parts: Uint8Array<ArrayBuffer>[] = [];
        let size = 0;
        while (true) {
          const part = await reader.read();
          if (part.done) break;
          size += part.value.byteLength;
          if (size > limit) { await reader.cancel(); throw new Error("File exceeds preview size limit. Use Hex for larger files."); }
          parts.push(part.value);
        }
        return new Blob(parts).arrayBuffer();
      },
      async bytes() {
        if (!fs) throw new Error("No session available");
        const size = await fs.size(path);
        const cache = new PageCache(size, async (offset, length) => {
          const response = await fetch(url, { headers: { Range: `bytes=${offset}-${offset + length - 1}` } });
          if (response.status !== 206 || response.headers.get("Content-Range") !== `bytes ${offset}-${offset + length - 1}/${size}`) { await response.body?.cancel(); throw new Error("Invalid file range"); }
          const data = await response.arrayBuffer();
          if (data.byteLength !== length) throw new Error("Incomplete file range");
          return data;
        });
        return { name, size, read: (offset: number, length: number) => cache.read(offset, length) };
      },
      saveText: writable && fs ? (text: string) => fs.saveText(path, text).then(() => {}) : undefined,
      patch: writable && fs ? async (patches) => { await fs.patch(path, await fs.size(path), patches); } : undefined,
    } satisfies Source;
  }, [device, pid, path, fs, writable]);
}
