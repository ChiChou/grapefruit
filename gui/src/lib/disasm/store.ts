import type { Analysis, Annotation, SymbolEntry, LineComment } from "./types";
let database: Promise<IDBDatabase> | undefined;
function open() {
  return database ??= new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open("igf-disasm", 4);
    request.onupgradeneeded = () => {
      for (const name of ["analysis", "annotations", "symbols", "comments"]) {
        if (!request.result.objectStoreNames.contains(name)) request.result.createObjectStore(name);
      }
    };
    request.onerror = () => { database = undefined; reject(request.error); };
    request.onsuccess = () => {
      request.result.onversionchange = () => { request.result.close(); database = undefined; };
      resolve(request.result);
    };
  });
}
export async function read<T>(store: "analysis" | "annotations" | "symbols" | "comments", key: string): Promise<T | undefined> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const request = db.transaction(store).objectStore(store).get(key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}
export async function write(store: "analysis" | "annotations" | "symbols" | "comments", key: string, value: Analysis | Annotation | SymbolEntry[] | LineComment[]) {
  const db = await open();
  return new Promise<void>((resolve, reject) => {
    const tx = db.transaction(store, "readwrite");
    tx.objectStore(store).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Could not save analysis"));
    tx.onerror = () => reject(tx.error);
  });
}
export async function digest(data: ArrayBuffer) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", data)), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function annotations(identity: string): Promise<Record<string, Annotation>> {
  const db = await open();
  const prefix = JSON.stringify([identity]).slice(0, -1) + ",";
  return new Promise((resolve, reject) => {
    const result: Record<string, Annotation> = {};
    const cursor = db.transaction("annotations").objectStore("annotations").openCursor(IDBKeyRange.bound(prefix, prefix + "\uffff"));
    cursor.onerror = () => reject(cursor.error);
    cursor.onsuccess = () => {
      const row = cursor.result;
      if (!row) { resolve(result); return; }
      const [, offset] = JSON.parse(String(row.key)) as [string, string];
      result[offset] = row.value as Annotation;
      row.continue();
    };
  });
}
