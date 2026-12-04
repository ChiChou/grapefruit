/** Minimal executable images with one code section, generated without a host compiler. */
export function elf(machine: number, code: Uint8Array, wide: boolean, thumb = false): ArrayBuffer {
  const bytes = new Uint8Array(0x2100);
  const view = new DataView(bytes.buffer);
  const u16 = (at: number, value: number) => view.setUint16(at, value, true);
  const u32 = (at: number, value: number) => view.setUint32(at, value, true);
  const word = (at: number, value: number) => wide ? view.setBigUint64(at, BigInt(value), true) : u32(at, value);
  bytes.set([0x7f, 69, 76, 70, wide ? 2 : 1, 1, 1]);
  u16(16, 2); u16(18, machine); u32(20, 1);
  word(24, 0x1000 + (thumb ? 1 : 0));
  word(wide ? 32 : 28, wide ? 64 : 52);
  word(wide ? 40 : 32, 0x2000);
  u32(wide ? 48 : 36, machine === 40 ? 0x05000000 : 0);
  u16(wide ? 52 : 40, wide ? 64 : 52);
  u16(wide ? 54 : 42, wide ? 56 : 32);
  u16(wide ? 56 : 44, 1);
  u16(wide ? 58 : 46, wide ? 64 : 40);
  u16(wide ? 60 : 48, 3);
  u16(wide ? 62 : 50, 2);
  const ph = wide ? 64 : 52;
  u32(ph, 1);
  if (wide) {
    u32(ph + 4, 5); word(ph + 8, 0x1000); word(ph + 16, 0x1000); word(ph + 24, 0x1000);
    word(ph + 32, code.length); word(ph + 40, code.length); word(ph + 48, 0x1000);
  } else {
    u32(ph + 4, 0x1000); u32(ph + 8, 0x1000); u32(ph + 12, 0x1000);
    u32(ph + 16, code.length); u32(ph + 20, code.length); u32(ph + 24, 5); u32(ph + 28, 0x1000);
  }
  const sh = 0x2000 + (wide ? 64 : 40);
  u32(sh, 1); u32(sh + 4, 1); word(sh + 8, 6);
  word(sh + (wide ? 16 : 12), 0x1000); word(sh + (wide ? 24 : 16), 0x1000);
  word(sh + (wide ? 32 : 20), code.length); word(sh + (wide ? 48 : 32), 4);
  const strings = sh + (wide ? 64 : 40);
  u32(strings, 7); u32(strings + 4, 3);
  word(strings + (wide ? 24 : 16), 0x20e0); word(strings + (wide ? 32 : 20), 17);
  word(strings + (wide ? 48 : 32), 1);
  bytes.set(new TextEncoder().encode("\0.text\0.shstrtab\0"), 0x20e0);
  bytes.set(code, 0x1000);
  return bytes.buffer;
}

export function macho(code: Uint8Array): ArrayBuffer {
  const bytes = new Uint8Array(0x1000 + code.length);
  const view = new DataView(bytes.buffer);
  const u32 = (at: number, value: number) => view.setUint32(at, value, true);
  const u64 = (at: number, value: number) => view.setBigUint64(at, BigInt(value), true);
  const text = (at: number, value: string) => bytes.set(new TextEncoder().encode(value), at);
  u32(0, 0xfeedfacf); u32(4, 0x100000c); u32(8, 2); u32(12, 2);
  u32(16, 2); u32(20, 176);
  u32(32, 0x19); u32(36, 152); text(40, "__TEXT");
  u64(56, 0x1000); u64(64, 0x2000); u64(72, 0); u64(80, bytes.length);
  u32(88, 5); u32(92, 5); u32(96, 1);
  text(104, "__text"); text(120, "__TEXT");
  u64(136, 0x2000); u64(144, code.length); u32(152, 0x1000); u32(156, 2); u32(168, 0x80000400);
  u32(184, 0x80000028); u32(188, 24); u64(192, 0x1000);
  bytes.set(code, 0x1000);
  return bytes.buffer;
}

export function linkedElf(): ArrayBuffer {
  const bytes = new Uint8Array(0x2200);
  bytes.set(new Uint8Array(elf(183, new Uint8Array([0x00, 0x80, 0x00, 0x10, 0x01, 0x00, 0x00, 0x14, 0xc0, 0x03, 0x5f, 0xd6]), true)));
  const view = new DataView(bytes.buffer);
  const names = "\0.text\0.shstrtab\0.data\0";
  view.setUint16(60, 4, true);
  view.setBigUint64(0x2080 + 24, 0x2180n, true);
  view.setBigUint64(0x2080 + 32, BigInt(names.length), true);
  bytes.fill(0, 0x20c0, 0x2100);
  view.setUint32(0x20c0, names.indexOf(".data"), true);
  view.setUint32(0x20c4, 1, true);
  view.setBigUint64(0x20c8, 3n, true);
  view.setBigUint64(0x20d0, 0x2000n, true);
  view.setBigUint64(0x20d8, 0x1800n, true);
  view.setBigUint64(0x20e0, 8n, true);
  view.setBigUint64(0x20f0, 1n, true);
  bytes.set(new TextEncoder().encode(names), 0x2180);
  bytes.set(new TextEncoder().encode("context\0"), 0x1800);
  return bytes.buffer;
}

export function largeElf(): ArrayBuffer {
  const bytes = new Uint8Array(0xb000);
  bytes.set(new Uint8Array(elf(183, new Uint8Array([0x1f, 0x20, 0x03, 0xd5]), true)));
  const view = new DataView(bytes.buffer);
  view.setBigUint64(64 + 8, 0x3000n, true);
  view.setBigUint64(64 + 32, 0x8000n, true);
  view.setBigUint64(64 + 40, 0x8000n, true);
  view.setBigUint64(0x2040 + 24, 0x3000n, true);
  view.setBigUint64(0x2040 + 32, 0x8000n, true);
  for (let at = 0x3000; at < bytes.length; at += 4) view.setUint32(at, 0xd503201f, true);
  view.setUint32(bytes.length - 4, 0xd65f03c0, true);
  return bytes.buffer;
}

export function symbolElf(): ArrayBuffer {
  const bytes = new Uint8Array(0x2500);
  bytes.set(new Uint8Array(linkedElf()));
  const view = new DataView(bytes.buffer);
  const names = "\0.text\0.shstrtab\0.data\0.symtab\0.strtab\0";
  bytes.set(new TextEncoder().encode(names), 0x2180);
  view.setBigUint64(0x2080 + 32, BigInt(names.length), true);
  view.setUint16(60, 6, true);
  for (const [at, name, type, offset, size] of [[0x2100, ".symtab", 2, 0x2300, 96], [0x2140, ".strtab", 3, 0x2400, 31]] as const) {
    view.setUint32(at, names.indexOf(name), true); view.setUint32(at + 4, type, true);
    view.setBigUint64(at + 24, BigInt(offset), true); view.setBigUint64(at + 32, BigInt(size), true);
    view.setBigUint64(at + 48, 1n, true);
  }
  view.setUint32(0x2100 + 40, 5, true); view.setUint32(0x2100 + 44, 1, true); view.setBigUint64(0x2100 + 56, 24n, true);
  const strings = "\0code_target\0data_target\0imported\0";
  bytes.set(new TextEncoder().encode(strings), 0x2400);
  view.setBigUint64(0x2140 + 32, BigInt(strings.length), true);
  for (const [i, name, address, section, type] of [[1, "code_target", 0x1008, 1, 0x12], [2, "data_target", 0x2000, 3, 0x11], [3, "imported", 0, 0, 0x12]] as const) {
    const at = 0x2300 + i * 24;
    view.setUint32(at, strings.indexOf(name), true); bytes[at + 4] = type;
    view.setUint16(at + 6, section, true); view.setBigUint64(at + 8, BigInt(address), true);
  }
  return bytes.buffer;
}
