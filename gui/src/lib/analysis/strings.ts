import type { Image } from "../lief/types.ts";

export const stride = 16;
export const encodings = ["utf-8", "utf-16le", "utf-16be"] as const;
export interface Entry { offset: number; length: number; encoding: number; format: boolean }
export function entry(index: ArrayBuffer, row: number): Entry {
  const view = new DataView(index, row * stride, stride);
  return { offset: view.getFloat64(0, true), length: view.getUint32(8, true), encoding: view.getUint8(12), format: !!view.getUint8(13) };
}
const decoders = encodings.map((encoding) => new TextDecoder(encoding));
export function value(data: ArrayBuffer, item: Entry, limit = item.length) {
  return decoders[item.encoding].decode(new Uint8Array(data, item.offset, Math.min(item.length, limit)));
}
export function scan(data: ArrayBuffer, image: Image): ArrayBuffer {
  const bytes = new Uint8Array(data);
  const rows = new Map<string, Entry>();
  const printable = (cp: number) => cp === 9 || cp === 10 || cp === 13 || (cp >= 32 && cp !== 127 && !(cp >= 128 && cp < 160) && cp !== 0xfffe && cp !== 0xffff);
  const add = (offset: number, length: number, encoding: number, format: boolean) => {
    const key = `${offset}:${length}:${encoding}`;
    if (!rows.has(key) || format) rows.set(key, { offset, length, encoding, format });
  };
  const run = (start: number, end: number, encoding: number, minimum: number, format: boolean) => {
    let begin = start, count = 0, pos = start;
    while (pos < end) {
      let cp = bytes[pos], size = 1;
      if (encoding) {
        size = 2;
        cp = pos + 1 < end ? encoding === 1 ? bytes[pos] | bytes[pos + 1] << 8 : bytes[pos] << 8 | bytes[pos + 1] : 0;
        // Blind UTF-16 candidates need a zero high byte to avoid interpreting machine code as text.
        if (!format && cp > 127) cp = 0;
        if (cp >= 0xd800 && cp <= 0xdfff) cp = 0;
      } else if (cp >= 128) {
        size = cp >= 0xc2 && cp <= 0xdf ? 2 : cp >= 0xe0 && cp <= 0xef ? 3 : cp >= 0xf0 && cp <= 0xf4 ? 4 : 0;
        cp = size ? cp & (0x7f >> size) : 0;
        for (let j = 1; j < size; j++) {
          if (pos + j >= end || (bytes[pos + j] & 0xc0) !== 0x80) { size = 0; break; }
          cp = cp << 6 | bytes[pos + j] & 0x3f;
        }
        if (!size || cp < (size === 2 ? 128 : size === 3 ? 2048 : 65536) || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) { cp = 0; size = 1; }
      }
      if (printable(cp)) count++;
      else {
        if (count >= minimum) add(begin, pos - begin, encoding, format);
        begin = pos + size; count = 0;
      }
      pos += size;
    }
    if (count >= minimum) add(begin, Math.min(pos, end) - begin, encoding, format);
  };
  run(0, bytes.length, 0, 4, false);
  for (const encoding of [1, 2]) for (const alignment of [0, 1]) run(alignment, bytes.length, encoding, 4, false);
  for (const section of image.sections) {
    const known = image.info.format === "Mach-O" ? ["__cstring", "__objc_methname", "__objc_classname", "__objc_methtype", "__ustring"].includes(section.name) : section.type === "STRTAB" || !!((section.flags ?? 0) & 0x20);
    if (!known || !section.file_size) continue;
    const start = section.offset, end = Math.min(bytes.length, start + section.file_size);
    if (!Number.isSafeInteger(start) || start < 0 || start >= end) continue;
    run(start, end, section.name === "__ustring" ? 1 : 0, 1, true);
  }
  const sorted = [...rows.values()].sort((a, b) => a.offset - b.offset || a.encoding - b.encoding);
  const result = new ArrayBuffer(sorted.length * stride), view = new DataView(result);
  sorted.forEach((item, i) => { const at = i * stride; view.setFloat64(at, item.offset, true); view.setUint32(at + 8, item.length, true); view.setUint8(at + 12, item.encoding); view.setUint8(at + 13, +item.format); });
  return result;
}
