import { test } from 'node:test';
import assert from 'node:assert/strict';
import { headerSize, segments } from '../src/common/binary-layout.ts';

function macho() {
  const data = new ArrayBuffer(176), v = new DataView(data);
  v.setUint32(0, 0xfeedfacf, true); v.setUint32(16, 2, true); v.setUint32(20, 144, true);
  for (const [i, name] of ['__TEXT', '__DATA'].entries()) {
    const p = 32 + i * 72; v.setUint32(p, 0x19, true); v.setUint32(p + 4, 72, true);
    new Uint8Array(data, p + 8, name.length).set(new TextEncoder().encode(name));
    v.setBigUint64(p + 24, 0x100000000n + BigInt(i) * 0x2000n, true); v.setBigUint64(p + 32, 0x2000n, true);
    v.setBigUint64(p + 40, BigInt(i) * 0x2000n, true); v.setBigUint64(p + 48, i ? 0x1000n : 0x2000n, true); v.setUint32(p + 60, i ? 3 : 5, true);
  }
  return data;
}
test('Mach-O layout applies slide while retaining file-backed and zero-fill sizes', () => {
  const result = segments(macho(), '0x900000000');
  assert.equal(result[0].address, '0x900000000');
  assert.equal(result[1].address, '0x900002000');
  assert.equal(result[1].offset, '0x2000');
  assert.equal(result[1].fileSize, 4096); assert.equal(result[1].size, 8192);
  assert.equal(result[0].protection, 'r-x');
});
for (const wide of [false, true]) test(`ELF ${wide ? 64 : 32} layout retains permissions and load bias`, () => {
  const data = new ArrayBuffer(120), v = new DataView(data);
  v.setUint32(0, 0x7f454c46); v.setUint8(4, wide ? 2 : 1); v.setUint8(5, 1);
  if (wide) v.setBigUint64(32, 64n, true); else v.setUint32(28, 64, true);
  v.setUint16(wide ? 54 : 42, wide ? 56 : 32, true); v.setUint16(wide ? 56 : 44, 1, true);
  v.setUint32(64, 1, true);
  if (wide) { v.setUint32(68, 5, true); v.setBigUint64(80, 0x1000n, true); v.setBigUint64(96, 0x1000n, true); v.setBigUint64(104, 0x2000n, true); }
  else { v.setUint32(72, 0x1000, true); v.setUint32(80, 0x1000, true); v.setUint32(84, 0x2000, true); v.setUint32(88, 5, true); }
  assert.deepEqual(segments(data, '0x7000')[0], { name: 'LOAD 0', address: '0x7000', offset: '0x0', size: 8192, fileSize: 4096, protection: 'r-x' });
});
test('shared-cache Mach-O derives slide from TEXT while retaining cache file offsets', () => {
  const data = macho(), v = new DataView(data);
  v.setUint32(24, 0x80000000, true);
  v.setBigUint64(32 + 40, 0x120000n, true);
  v.setBigUint64(104 + 40, 0x240000n, true);
  const result = segments(data, '0x900000000');
  assert.equal(result[0].address, '0x900000000');
  assert.equal(result[0].offset, '0x120000');
  assert.equal(result[1].address, '0x900002000');
  v.setUint32(24, 0, true);
  assert.throws(() => segments(data, '0x900000000'), /No Mach-O header mapping/);
});
test('binary layout rejects oversized, truncated and non-advancing command tables', () => {
  const data = macho(), v = new DataView(data);
  v.setUint32(36, 0, true); assert.throws(() => segments(data, '0x1000'), /command size/);
  v.setUint32(20, 0x200000, true); assert.throws(() => headerSize(data), /limit/);
  assert.throws(() => segments(macho().slice(0, 64), '0x1000'), /Truncated/);
});
