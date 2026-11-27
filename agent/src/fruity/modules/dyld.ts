import ObjC from 'frida-objc-bridge';
import { getGlobalExport } from '@/lib/polyfill.js';

function api() {
  const at = (name: string) => { const address = getGlobalExport(name); if (!address) throw new Error(`dyld introspection unavailable: ${name}`); return address; };
  return {
    process: new NativeFunction(at('dyld_process_create_for_current_task'), 'pointer', []),
    snapshot: new NativeFunction(at('dyld_process_snapshot_create_for_process'), 'pointer', ['pointer', 'pointer']),
    dispose: new NativeFunction(at('dyld_process_dispose'), 'void', ['pointer']),
    release: new NativeFunction(at('dyld_process_snapshot_dispose'), 'void', ['pointer']),
    cache: new NativeFunction(at('dyld_process_snapshot_get_shared_cache'), 'pointer', ['pointer']),
    base: new NativeFunction(at('dyld_shared_cache_get_base_address'), 'uint64', ['pointer']),
    size: new NativeFunction(at('dyld_shared_cache_get_mapped_size'), 'uint64', ['pointer']),
    images: new NativeFunction(at('dyld_shared_cache_for_each_image'), 'void', ['pointer', 'pointer']),
    name: new NativeFunction(at('dyld_image_get_installname'), 'pointer', ['pointer']),
    segments: new NativeFunction(at('dyld_image_for_each_segment_info'), 'bool', ['pointer', 'pointer']),
  };
}

function withCache<T>(run: (native: ReturnType<typeof api>, cache: NativePointer) => T): T {
  const native = api(), process = native.process();
  if (process.isNull()) throw new Error('Cannot inspect dyld process metadata');
  let snapshot = NULL;
  try {
    const error = Memory.alloc(4); error.writeU32(0);
    snapshot = native.snapshot(process, error);
    if (snapshot.isNull()) throw new Error(`Cannot capture dyld metadata (${error.readU32()})`);
    const cache = native.cache(snapshot);
    if (cache.isNull()) throw new Error('This process does not use a dyld shared cache');
    return run(native, cache);
  } finally { if (!snapshot.isNull()) native.release(snapshot); native.dispose(process); }
}

const number = (n: UInt64) => { const value = Number(n.toString()); if (!Number.isSafeInteger(value) || value < 0) throw new Error('Unsupported dyld range'); return value; };
const text = (p: NativePointer) => {
  if (p.isNull()) return '';
  let length = 0;
  while (length < 4096 && p.add(length).readU8() !== 0) length++;
  if (length === 4096) throw new Error('dyld string exceeds 4 KiB');
  return p.readUtf8String(length) ?? '';
};

export function capture() {
  return withCache((native, cache) => {
    const base = ptr(native.base(cache).toString()), size = number(native.size(cache));
    const loaded = new Map(Process.enumerateModules().map((m) => [m.path, m]));
    const images: { path: string; loaded: boolean; address?: string; size?: number }[] = [], issues: string[] = [];
    let partial = false, total = 0;
    const deadline = Date.now() + 1000;
    native.images(cache, new ObjC.Block({ retType: 'void', argTypes: ['pointer'], implementation(image: NativePointer) {
      total++;
      if (images.length >= 15000 || Date.now() > deadline) { partial = true; return; }
      try { const path = text(native.name(image)); if (!path) return; const mod = loaded.get(path); images.push({ path, loaded: !!mod, address: mod?.base.toString(), size: mod?.size }); }
      catch (error) { if (issues.length < 10) issues.push(String(error)); partial = true; }
    } }));
    const ranges = Process.enumerateRanges({ protection: '---', coalesce: false }).filter((r) => r.base.compare(base.add(size)) < 0 && r.base.add(r.size).compare(base) > 0);
    const mappings = ranges.slice(0, 4096).map((r) => { const start = r.base.compare(base) < 0 ? base : r.base, end = r.base.add(r.size).compare(base.add(size)) > 0 ? base.add(size) : r.base.add(r.size); return { address: start.toString(), size: Number(end.sub(start).toString()), protection: r.protection, file: r.file?.path }; });
    return { capturedAt: Date.now(), base: base.toString(), size, images, total, mappings, partial: partial || ranges.length > 4096, issues };
  });
}

export function inspect(path: string) {
  return withCache((native, cache) => {
    const segments: { name: string; address: string; size: number; protection: string }[] = [], issues: string[] = [];
    let found = false, partial = false;
    native.images(cache, new ObjC.Block({ retType: 'void', argTypes: ['pointer'], implementation(image: NativePointer) {
      if (found) return;
      try {
        if (text(native.name(image)) !== path) return;
        found = true;
        const ok = native.segments(image, new ObjC.Block({ retType: 'void', argTypes: ['pointer', 'uint64', 'uint64', 'int'], implementation(name: NativePointer, addr: UInt64, size: UInt64, perm: number) {
          try { if (segments.length >= 256) { partial = true; return; } segments.push({ name: text(name), address: `0x${addr.toString(16)}`, size: number(size), protection: `${perm & 1 ? 'r' : '-'}${perm & 2 ? 'w' : '-'}${perm & 4 ? 'x' : '-'}` }); }
          catch (error) { issues.push(String(error)); }
        } }));
        if (!ok) issues.push('Segment metadata is unavailable for this image');
      } catch (error) { if (issues.length < 10) issues.push(String(error)); }
    } }));
    if (!found) throw new Error('Image is no longer present in the cache');
    const mod = Process.enumerateModules().find((item) => item.path === path);
    const all = mod?.enumerateSections() ?? [];
    const sections = all.slice(0, 4096).map((section) => {
      const start = BigInt(section.address.toString()), end = start + BigInt(section.size);
      const segment = segments.find((item) => start >= BigInt(item.address) && end <= BigInt(item.address) + BigInt(item.size));
      return { name: section.name, segment: segment?.name, address: section.address.toString(), size: section.size, protection: Process.findRangeByAddress(section.address)?.protection ?? segment?.protection ?? '---' };
    });
    partial ||= all.length > sections.length;
    if (!mod) issues.push('Section metadata is unavailable because the image is no longer loaded');
    return { path, capturedAt: Date.now(), segments, sections, partial, issues };
  });
}

export function symbols(path: string, filter = '') {
  return withCache((native, cache) => {
    const address = getGlobalExport('dyld_image_local_nlist_content_4Symbolication');
    if (!address) throw new Error('Local symbol introspection unavailable');
    const content = new NativeFunction(address, 'bool', ['pointer', 'pointer']);
    const mod = Process.enumerateModules().find((m) => m.path === path);
    const slideFn = getGlobalExport('_dyld_get_image_slide');
    const slide = mod && slideFn ? new NativeFunction(slideFn, Process.pointerSize === 8 ? 'int64' : 'int', ['pointer'])(mod.base) : undefined;
    const items: { name: string; value: string; address?: string }[] = [], issues: string[] = [];
    let found = false, available = false, partial = false, total = 0;
    const query = filter.toLowerCase().slice(0, 256);
    native.images(cache, new ObjC.Block({ retType: 'void', argTypes: ['pointer'], implementation(image: NativePointer) {
      if (found) return;
      try {
        if (text(native.name(image)) !== path) return;
        found = true;
        available = !!content(image, new ObjC.Block({ retType: 'void', argTypes: ['pointer', 'uint64', 'pointer'], implementation(table: NativePointer, count: UInt64, strings: NativePointer) {
          try {
            total = number(count);
            const stride = Process.pointerSize === 8 ? 16 : 12, deadline = Date.now() + 200;
            for (let i = 0; i < Math.min(total, 200000); i++) {
              if (items.length >= 1000 || Date.now() > deadline) { partial = true; break; }
              const entry = table.add(i * stride), type = entry.add(4).readU8();
              if ((type & 0xe0) !== 0 || (type & 0x0e) !== 0x0e) continue;
              const name = text(strings.add(entry.readU32()));
              if (!name.toLowerCase().includes(query)) continue;
              const value = Process.pointerSize === 8 ? ptr(entry.add(8).readU64().toString()) : ptr(entry.add(8).readU32());
              items.push({ name, value: value.toString(), address: slide !== undefined ? value.add(slide).toString() : undefined });
            }
            partial ||= total > 200000;
          } catch (error) { issues.push(String(error)); partial = true; }
        } }));
      } catch (error) { if (issues.length < 10) issues.push(String(error)); }
    } }));
    if (!found) throw new Error('Image is no longer present in the cache');
    return { capturedAt: Date.now(), available, items, total, partial, issues };
  });
}
