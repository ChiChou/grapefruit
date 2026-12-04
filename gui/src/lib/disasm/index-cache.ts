const version = 1;
export const stride = 20;
export const header = 8;
export function pack(rows: [number, number, number][]): ArrayBuffer {
  rows.sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]);
  const unique = rows.filter((row, i) => !i || row.some((value, j) => value !== rows[i - 1][j]));
  const data = new ArrayBuffer(header + unique.length * stride);
  const view = new DataView(data);
  view.setUint32(0, 0x58524631); view.setUint32(4, unique.length, true);
  unique.forEach(([to, from, kind], i) => { const at = header + i * stride; view.setBigUint64(at, BigInt(to), true); view.setBigUint64(at + 8, BigInt(from), true); view.setUint32(at + 16, kind, true); });
  return data;
}
export function lookup(data: ArrayBuffer, target: number): { from: number; kind: string }[] {
  const view = new DataView(data);
  if (data.byteLength < header || view.getUint32(0) !== 0x58524631 || view.getUint32(4, true) * stride + header !== data.byteLength) throw new Error("Invalid reference index");
  let low = 0, high = view.getUint32(4, true);
  const to = (i: number) => Number(view.getBigUint64(header + i * stride, true));
  while (low < high) { const mid = (low + high) >>> 1; if (to(mid) < target) low = mid + 1; else high = mid; }
  const result = [];
  for (let i = low; i < view.getUint32(4, true) && to(i) === target; i++) result.push({ from: Number(view.getBigUint64(header + i * stride + 8, true)), kind: ["data", "call", "jump"][view.getUint32(header + i * stride + 16, true)] ?? "data" });
  return result;
}
export async function cache() {
  return new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open("igf-xrefs", version);
    request.onupgradeneeded = () => request.result.createObjectStore("indexes");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}
export async function cached(db: IDBDatabase, key: string): Promise<ArrayBuffer | undefined> {
  return new Promise((resolve, reject) => { const request = db.transaction("indexes").objectStore("indexes").get(key); request.onsuccess = () => resolve(request.result?.data); request.onerror = () => reject(request.error); });
}
export async function save(db: IDBDatabase, key: string, data: ArrayBuffer) {
  return new Promise<void>((resolve, reject) => {
    const tx = db.transaction("indexes", "readwrite");
    const store = tx.objectStore("indexes");
    store.put({ data, at: Date.now() }, key);
    const request = store.openCursor();
    const entries: { key: IDBValidKey; at: number; size: number }[] = [];
    request.onsuccess = () => {
      const cursor = request.result;
      if (cursor) { entries.push({ key: cursor.key, at: cursor.value.at, size: cursor.value.data.byteLength }); cursor.continue(); return; }
      entries.sort((a, b) => b.at - a.at);
      let total = 0;
      entries.forEach((entry, i) => { total += entry.size; if (i >= 16 || total > 128 * 1024 * 1024) store.delete(entry.key); });
    };
    tx.oncomplete = () => resolve(); tx.onabort = () => reject(tx.error); tx.onerror = () => reject(tx.error);
  });
}
