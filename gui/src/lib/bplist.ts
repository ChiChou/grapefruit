import type { Value } from "./plist";

export function parse(data: ArrayBuffer): Value {
  const bytes = new Uint8Array(data), view = new DataView(data);
  if (data.byteLength < 40 || new TextDecoder().decode(bytes.subarray(0, 8)) !== "bplist00") throw new Error("Invalid binary plist");
  const end = bytes.length - 32;
  const uint = (offset: number, size: number, limit = bytes.length): number => {
    if (size < 1 || size > 8 || offset < 0 || offset + size > limit) throw new Error("Invalid plist integer range");
    let value = 0;
    for (let i = 0; i < size; i++) value = value * 256 + bytes[offset + i];
    if (!Number.isSafeInteger(value)) throw new Error("Plist integer exceeds safe range");
    return value;
  };
  const width = bytes[end + 6], refs = bytes[end + 7];
  const count = uint(end + 8, 8), root = uint(end + 16, 8), table = uint(end + 24, 8);
  if (!count || count > 100000 || root >= count || table < 8 || table + count * width > end || refs < 1 || refs > 8) throw new Error("Invalid plist table");
  const active = new Set<number>();
  let visited = 0;
  const read = (id: number, depth: number): Value => {
    if (id >= count || depth > 64 || ++visited > 100000 || active.has(id)) throw new Error("Invalid or oversized plist object graph");
    active.add(id);
    try {
      let pos = uint(table + id * width, width, end);
      if (pos < 8 || pos >= table) throw new Error("Invalid plist object offset");
      const marker = bytes[pos++], type = marker >> 4, low = marker & 15;
      const range = (size: number) => { if (!Number.isSafeInteger(size) || size < 0 || pos + size > table) throw new Error("Truncated plist object"); };
      if (type === 0) { if (low === 0) return null; if (low === 8 || low === 9) return low === 9; }
      if (type === 1) {
        const size = 2 ** low; range(size);
        if (size > 16) throw new Error("Unsupported plist integer");
        let n = 0n; for (let i = 0; i < size; i++) n = n * 256n + BigInt(bytes[pos + i]);
        if (size >= 8 && bytes[pos] & 128) n -= 1n << BigInt(size * 8);
        return n >= BigInt(Number.MIN_SAFE_INTEGER) && n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : { $integer: String(n) };
      }
      if (type === 2 || marker === 0x33) {
        const size = 2 ** low; range(size);
        if (size !== 4 && size !== 8) throw new Error("Invalid plist real");
        const n = size === 4 ? view.getFloat32(pos) : view.getFloat64(pos);
        return marker === 0x33 ? { $date: new Date(978307200000 + n * 1000).toISOString() } : Number.isFinite(n) ? n : { $real: String(n) };
      }
      if (type === 8) return { "CF$UID": uint(pos, low + 1, table) };
      let length = low;
      if (low === 15) {
        range(1); const tag = bytes[pos++];
        if (tag >> 4 !== 1) throw new Error("Invalid plist length");
        const size = 2 ** (tag & 15); length = uint(pos, size, table); pos += size;
      }
      if (length > 1048576) throw new Error("Plist value exceeds inspection limit");
      if (type === 4) { range(length); let raw = ""; for (const byte of bytes.subarray(pos, pos + length)) raw += String.fromCharCode(byte); return { $data: btoa(raw) }; }
      if (type === 5 || type === 6) { const size = length * (type === 6 ? 2 : 1); range(size); return new TextDecoder(type === 6 ? "utf-16be" : "utf-8", { fatal: true }).decode(bytes.subarray(pos, pos + size)); }
      if (type === 10 || type === 12 || type === 13) {
        range(length * refs * (type === 13 ? 2 : 1));
        const ref = (i: number) => uint(pos + i * refs, refs, table);
        if (type !== 13) return Array.from({ length }, (_, i) => read(ref(i), depth + 1));
        const result: Record<string, Value> = Object.create(null);
        for (let i = 0; i < length; i++) { const key = read(ref(i), depth + 1); if (typeof key !== "string" || Object.hasOwn(result, key)) throw new Error("Invalid plist dictionary key"); result[key] = read(ref(length + i), depth + 1); }
        return result;
      }
      throw new Error("Unsupported plist object");
    } finally { active.delete(id); }
  };
  return read(root, 0);
}
