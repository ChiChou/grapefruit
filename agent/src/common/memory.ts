import { validate, type Patch } from "@/common/patch.js";

function safeBound(p: NativePointer): NativePointer {
  const range = Process.findRangeByAddress(p);
  if (range && range.protection.includes("r"))
    return range.base.add(range.size);

  throw new Error(`memory address ${p} cannot be read`);
}

export function dump(address: string, size: number) {
  const LIMIT = 1024 * 1024;
  if (!Number.isSafeInteger(size) || size < 1 || size > LIMIT)
    throw new Error("Read between 1 byte and 1 MiB at a time");
  const p = ptr(address);
  const maxSize = Math.min(size, Number(safeBound(p).sub(p).toString()));
  return p.readByteArray(maxSize);
}

export function patch(address: string, size: number, patches: Patch[]) {
  validate(size, patches);
  const base = ptr(address);
  const range = Process.findRangeByAddress(base);
  if (!range || !range.protection.includes("r") || !range.protection.includes("w") || base.add(size).compare(range.base.add(range.size)) > 0)
    throw new Error("Memory range is no longer readable and writable");
  const current = (item: Patch) => new Uint8Array(base.add(item.offset).readByteArray(item.before.length)!);
  const stale = (item: Patch) => {
    const bytes = current(item);
    return item.before.some((byte, index) => bytes[index] !== byte);
  };
  if (patches.some(stale)) throw new Error("Memory changed since it was read. Reload before editing again.");
  let written = 0;
  for (const item of patches) {
    if (stale(item)) throw new Error(`Memory changed during commit after ${written} bytes were written`);
    base.add(item.offset).writeByteArray(item.after);
    written += item.after.length;
  }
  return written;
}

export interface Range {
  base: string;
  size: number;
  protection: string;
}

export interface Region extends Range {
  file?: { path: string; offset: number; size: number };
  module?: string;
  modulePath?: string;
}

export function regions() {
  const startedAt = Date.now();
  const ranges = Process.enumerateRanges({ protection: "---", coalesce: false });
  const modules = new ModuleMap();
  const limit = 20000;
  const items: Region[] = ranges.slice(0, limit).map((range) => ({
    base: range.base.toString(),
    size: range.size,
    protection: range.protection,
    file: range.file,
    module: modules.findName(range.base) ?? undefined,
    modulePath: modules.findPath(range.base) ?? undefined,
  }));
  return { startedAt, capturedAt: Date.now(), items, total: ranges.length, truncated: ranges.length > limit };
}

export function allocedRanges(): Range[] {
  return Process.enumerateMallocRanges().map(({ base, size, protection }) => ({
    base: base.toString(),
    size,
    protection,
  }));
}

export function addressInfo(address: string) {
  const p = ptr(address);

  const range = Process.findRangeByAddress(p);
  const mod = Process.findModuleByAddress(p);

  return {
    module: mod
      ? { name: mod.name, base: mod.base.toString(), size: mod.size, path: mod.path }
      : null,
    range: range
      ? { base: range.base.toString(), size: range.size, protection: range.protection, file: range.file ?? null }
      : null,
  };
}

let scanning = false;

export function scan(pattern: string, protections: string[] | string = "r--", unowned = false) {
  if (scanning) throw new Error("scan already in progress");
  const allowed = new Set(["r--", "rw-", "r-x", "rwx"]);
  const selected = [...new Set(typeof protections === "string" ? [protections] : protections)];
  if (!selected.length || selected.some((item) => !allowed.has(item))) throw new Error("select readable memory protections");
  scanning = true;

  const modules = unowned ? new ModuleMap() : undefined;
  const ranges = selected.flatMap((protection) => Process.enumerateRanges(protection)).filter((range) => !modules?.find(range.base)).sort((a, b) => a.base.compare(b.base));
  let matchCount = 0;

  (async () => {
    for (let i = 0; i < ranges.length; i++) {
      if (!scanning) break;
      const range = ranges[i];

      send({ subject: "memoryScan", event: "progress", current: i, total: ranges.length });

      await Memory.scan(range.base, range.size, pattern, {
        onMatch(address, size) {
          if (!scanning) return "stop";
          matchCount++;
          const preview = address.readByteArray(Math.min(size, 64));
          send({
            subject: "memoryScan",
            event: "match",
            address: address.toString(),
            size,
          }, preview);
        },
        onError() {
          // skip unreadable ranges
        },
        onComplete() {},
      });
    }
    scanning = false;
    send({ subject: "memoryScan", event: "done", count: matchCount });
  })();
}

export function stopScan() {
  scanning = false;
}

export function codeInfo(address: string) {
  const p = ptr(address), range = Process.findRangeByAddress(p), mod = Process.findModuleByAddress(p);
  if (!range) throw new Error("Address is no longer mapped");
  const all = mod?.enumerateSections().filter((s) => s.address.compare(range.base.add(range.size)) < 0 && s.address.add(s.size).compare(range.base) > 0) ?? [];
  return { capturedAt: Date.now(), base: range.base.toString(), size: range.size, protection: range.protection, module: mod ? { name: mod.name, path: mod.path, base: mod.base.toString() } : null, sections: all.slice(0, 1024).map((s) => ({ name: s.name, address: s.address.toString(), size: s.size })), partial: all.length > 1024 };
}

export function references(items: { address: string; size?: number; data?: boolean }[]) {
  if (items.length > 256) throw new Error("Resolve at most 256 references at a time");
  return items.map(({ address, size, data }) => {
    const p = ptr(address);
    const range = Process.findRangeByAddress(p);
    let name: string | null = null;
    let value: string | undefined;
    try { name = DebugSymbol.fromAddress(p).name; } catch { /* Unnamed address. */ }
    if ((size === 4 || size === 8) && range?.protection.includes("r") && !range.protection.includes("w") && p.add(size).compare(range.base.add(range.size)) <= 0) {
      try { value = size === 8 ? `0x${p.readU64().toString(16)}` : `0x${p.readU32().toString(16)}`; } catch { /* Mapping changed. */ }
    }
    let text: string | undefined;
    if (data && range?.protection.includes("r")) {
      try {
        const bytes = new Uint8Array(p.readByteArray(Math.min(96, Number(range.base.add(range.size).sub(p).toString())))!);
        const end = bytes.indexOf(0);
        if (end >= 3 && bytes.subarray(0, end).every((b) => b >= 32 && b <= 126)) text = String.fromCharCode(...bytes.subarray(0, end));
      } catch { /* Mapping changed. */ }
    }
    return { address, name, value, text };
  });
}
