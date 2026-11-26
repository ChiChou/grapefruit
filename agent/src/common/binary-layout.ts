export interface Segment { name: string; address: string; offset: string; size: number; fileSize: number; protection: string }
const limit = 1024 * 1024;
const hex = (n: bigint) => `0x${n.toString(16)}`;
const count = (n: bigint) => { if (n < BigInt(0) || n > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Unsupported binary range'); return Number(n); };
const access = (n: number) => `${n & 1 ? 'r' : '-'}${n & 2 ? 'w' : '-'}${n & 4 ? 'x' : '-'}`;

export function headerSize(data: ArrayBuffer): number {
  const v = new DataView(data);
  if (v.byteLength < 64) throw new Error('Truncated binary header');
  const magic = v.getUint32(0, true);
  let size: number;
  if (magic === 0xfeedfacf || magic === 0xfeedface) size = (magic === 0xfeedfacf ? 32 : 28) + v.getUint32(20, true);
  else if (v.getUint32(0, false) === 0x7f454c46) {
    if (v.getUint8(5) !== 1 || ![1, 2].includes(v.getUint8(4))) throw new Error('Unsupported ELF encoding');
    const wide = v.getUint8(4) === 2;
    const offset = wide ? count(v.getBigUint64(32, true)) : v.getUint32(28, true);
    const stride = v.getUint16(wide ? 54 : 42, true), num = v.getUint16(wide ? 56 : 44, true);
    if (num > 512 || stride < (wide ? 56 : 32)) throw new Error('Invalid ELF program headers');
    size = Math.max(64, offset + stride * num);
  } else throw new Error('Unsupported loaded binary format');
  if (!Number.isSafeInteger(size) || size < 28 || size > limit) throw new Error('Binary header exceeds 1 MiB limit');
  return size;
}

export function segments(data: ArrayBuffer, base: string): Segment[] {
  const v = new DataView(data), end = headerSize(data), result: Segment[] = [];
  if (data.byteLength < end) throw new Error('Truncated binary commands');
  if (v.getUint32(0, false) === 0x7f454c46) {
    const wide = v.getUint8(4) === 2, stride = v.getUint16(wide ? 54 : 42, true), num = v.getUint16(wide ? 56 : 44, true);
    const offset = wide ? count(v.getBigUint64(32, true)) : v.getUint32(28, true);
    const word = (p: number) => wide ? v.getBigUint64(p, true) : BigInt(v.getUint32(p, true));
    const loads: { offset: bigint; address: bigint; size: number; fileSize: number; flags: number }[] = [];
    for (let i = 0; i < num; i++) {
      const p = offset + i * stride;
      if (v.getUint32(p, true) !== 1) continue;
      loads.push({ offset: word(p + (wide ? 8 : 4)), address: word(p + (wide ? 16 : 8)), fileSize: count(word(p + (wide ? 32 : 16))), size: count(word(p + (wide ? 40 : 20))), flags: v.getUint32(p + (wide ? 4 : 24), true) });
    }
    const first = loads.find((load) => load.offset === BigInt(0));
    if (!first) throw new Error('No ELF header mapping');
    const slide = BigInt(base) - first.address;
    for (const [i, load] of loads.entries()) {
      if (load.fileSize > load.size) throw new Error('ELF file size exceeds mapped size');
      const flags = load.flags;
      result.push({ name: `LOAD ${i}`, address: hex(load.address + slide), offset: hex(load.offset), size: load.size, fileSize: load.fileSize, protection: access((flags & 4 ? 1 : 0) | (flags & 2) | (flags & 1 ? 4 : 0)) });
    }
    return result;
  }
  const wide = v.getUint32(0, true) === 0xfeedfacf, num = v.getUint32(16, true);
  if (num > 4096) throw new Error('Too many Mach-O commands');
  let p = wide ? 32 : 28;
  for (let i = 0; i < num; i++) {
    if (p + 8 > end) throw new Error('Truncated Mach-O command');
    const cmd = v.getUint32(p, true), size = v.getUint32(p + 4, true);
    if (size < 8 || p + size > end) throw new Error('Invalid Mach-O command size');
    if (cmd === (wide ? 0x19 : 1)) {
      if (size < (wide ? 72 : 56)) throw new Error('Truncated Mach-O segment');
      const word = (off: number) => wide ? v.getBigUint64(p + off, true) : BigInt(v.getUint32(p + off, true));
      const name = Array.from(new Uint8Array(data, p + 8, 16)).map((c) => String.fromCharCode(c)).join('').split('\0')[0];
      result.push({ name, address: hex(word(24)), size: count(word(wide ? 32 : 28)), offset: hex(word(wide ? 40 : 32)), fileSize: count(word(wide ? 48 : 36)), protection: access(v.getUint32(p + (wide ? 60 : 44), true)) });
    }
    p += size;
  }
  const cached = (v.getUint32(24, true) & 0x80000000) !== 0;
  const header = cached
    ? result.find((s) => s.name === '__TEXT' && s.fileSize >= end)
    : result.find((s) => BigInt(s.offset) === BigInt(0) && s.fileSize >= end);
  if (!header) throw new Error('No Mach-O header mapping');
  const slide = BigInt(base) - BigInt(header.address);
  return result.filter((s) => s.name !== '__PAGEZERO' && s.size > 0).map((s) => ({ ...s, address: hex(BigInt(s.address) + slide) }));
}
