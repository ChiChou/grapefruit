import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';

class Pointer {
  value: bigint; data: Uint8Array; offset: number;
  constructor(value = 0n, data = new Uint8Array(64), offset = 0) { this.value = value; this.data = data; this.offset = offset; }
  isNull() { return this.value === 0n; }
  add(n: number | bigint) { return new Pointer(this.value + BigInt(n), this.data, this.offset + Number(n)); }
  sub(p: Pointer) { return new Pointer(this.value - p.value); }
  compare(p: Pointer) { return this.value < p.value ? -1 : this.value > p.value ? 1 : 0; }
  toString() { return `0x${this.value.toString(16)}`; }
  readU8() { return this.data[this.offset]; }
  readU32() { return 0; }
  writeU32() {}
  readUtf8String(n: number) { return new TextDecoder().decode(this.data.slice(this.offset, this.offset + n)); }
  readByteArray(n: number) { return this.data.slice(this.offset, this.offset + n).buffer; }
}
const string = (s: string) => new Pointer(1n, new TextEncoder().encode(s + '\0'));
const u64 = (n: bigint) => ({ toString: (radix = 10) => n.toString(radix) });
let released = 0, disposed = 0, failure = '';
const native: Record<string, Function> = {
  dyld_process_create_for_current_task: () => new Pointer(1n),
  dyld_process_snapshot_create_for_process: () => failure === 'snapshot' ? new Pointer() : new Pointer(2n),
  dyld_process_dispose: () => disposed++,
  dyld_process_snapshot_dispose: () => released++,
  dyld_process_snapshot_get_shared_cache: () => failure === 'cache' ? new Pointer() : new Pointer(3n),
  dyld_shared_cache_get_base_address: () => u64(0x1000n),
  dyld_shared_cache_get_mapped_size: () => u64(8192n),
  dyld_shared_cache_copy_uuid: () => {},
  dyld_shared_cache_for_each_file: (_: unknown, block: any) => block.implementation(string('/cache.1')),
  dyld_shared_cache_for_each_image: (_: unknown, block: any) => { block.implementation(string('/Loaded')); block.implementation(string('/Unused')); },
  dyld_image_get_installname: (p: Pointer) => p,
  dyld_image_for_each_segment_info: (_: unknown, block: any) => { block.implementation(string('__TEXT'), u64(0x1000n), u64(4096n), 5); return true; },
  dyld_image_local_nlist_content_4Symbolication: () => false,
};
Object.assign(globalThis, {
  __dyldTest: { ObjC: { Block: class { constructor(spec: object) { Object.assign(this, spec); } } }, getGlobalExport: (name: string) => native[name] ?? null },
  NativeFunction: function (fn: Function) { return fn; },
  Memory: { alloc: () => new Pointer(1n) }, NULL: new Pointer(), ptr: (v: string) => new Pointer(BigInt(v)),
  Process: { pointerSize: 8, enumerateModules: () => [{ path: '/Loaded', base: new Pointer(0x1000n) }], enumerateRanges: () => [{ base: new Pointer(0x1000n), size: 8192, protection: 'r-x', file: { path: '/cache.1' } }] },
});
const source = readFileSync(new URL('../src/fruity/modules/dyld.ts', import.meta.url), 'utf8').replace(/^import .*;\n/gm, '');
const module = await import(`data:text/javascript;base64,${Buffer.from('const { ObjC, getGlobalExport } = globalThis.__dyldTest;\n' + stripTypeScriptTypes(source)).toString('base64')}`);
test('dyld capture copies metadata and distinguishes cached images from loaded modules', () => {
  const result = module.capture();
  assert.deepEqual(result.images.map((i: any) => i.loaded), [true, false]);
  assert.equal(result.mappings[0].address, '0x1000');
  assert.equal(result.files[0], '/cache.1');
  assert.equal(released, 1); assert.equal(disposed, 1);
  assert.equal(module.inspect('/Unused').segments[0].address, '0x1000');
  assert.equal(module.symbols('/Unused').available, false);
});
test('dyld always disposes metadata handles after failed snapshot or absent cache', () => {
  released = disposed = 0; failure = 'snapshot'; assert.throws(() => module.capture(), /Cannot capture/);
  assert.equal(disposed, 1); assert.equal(released, 0);
  failure = 'cache'; assert.throws(() => module.capture(), /does not use/);
  assert.equal(disposed, 2); assert.equal(released, 1); failure = '';
});
