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

export function scan(pattern: string, protection: string = "r--") {
  if (scanning) throw new Error("scan already in progress");
  scanning = true;

  const ranges = Process.enumerateRanges(protection);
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
