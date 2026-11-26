import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
let protection = 'r-x', end = 0x100002000n, reads = 0;
class Pointer {
  value: bigint;
  constructor(value: bigint) { this.value = value; }
  add(n: number) { return new Pointer(this.value + BigInt(n)); }
  sub(p: Pointer) { return new Pointer(this.value - p.value); }
  toString() { return `0x${this.value.toString(16)}`; }
  readByteArray(size: number) { reads++; return new ArrayBuffer(size); }
}
Object.assign(globalThis, { ptr: (n: string) => new Pointer(BigInt(n)), Process: { findRangeByAddress: () => ({ base: new Pointer(0x1000n), size: Number(end - 0x1000n), protection }) } });
const source = readFileSync(new URL('../src/common/memory.ts', import.meta.url), 'utf8');
const module = await import(`data:text/javascript;base64,${Buffer.from(stripTypeScriptTypes(source)).toString('base64')}`);
test('memory reads preserve range sizes over 4 GiB, enforce limits and stop at the readable boundary', () => {
  assert.equal(module.dump('0x1000', 8192).byteLength, 8192);
  end = 0x1200n;
  assert.equal(module.dump('0x1000', 4096).byteLength, 512);
  const before = reads;
  for (const n of [0, -1, 1.5, Infinity, NaN, 1048577]) assert.throws(() => module.dump('0x1000', n), /1 MiB/);
  protection = '--x';
  assert.throws(() => module.dump('0x1000', 16), /cannot be read/);
  assert.equal(reads, before);
});
