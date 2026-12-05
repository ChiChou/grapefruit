import { scan } from "./strings";
import { cache, cached, save } from "../disasm/index-cache";
import type { Image } from "../lief/types";

self.onmessage = async ({ data: { data, image, persistent = true } }: MessageEvent<{ data: ArrayBuffer; image: Image; persistent?: boolean }>) => {
  let db: IDBDatabase | undefined;
  try {
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
    const key = `strings-2:${Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
    if (persistent) db = await cache().catch(() => undefined);
    let result = db ? await cached(db, key).catch(() => undefined) : undefined;
    if (!result) {
      result = scan(data, image);
      if (db) await save(db, key, result).catch(() => {});
    }
    self.postMessage({ result }, { transfer: [result] });
  } catch (error) { self.postMessage({ error: String(error) }); }
  finally { db?.close(); }
};
