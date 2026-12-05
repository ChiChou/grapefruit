import type { Facts } from "./types.js";
export function properties(data: Uint8Array, arch: string, is64: boolean, little = true): NonNullable<Facts["properties"]> {
  const result: NonNullable<Facts["properties"]> = {};
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const alignment = is64 ? 8 : 4;
  for (let offset = 0; offset < data.byteLength;) {
    if (offset + 8 > data.byteLength) throw new Error("Truncated GNU property header");
    const kind = view.getUint32(offset, little), size = view.getUint32(offset + 4, little);
    offset += 8;
    if (size > data.byteLength - offset) throw new Error("Truncated GNU property payload");
    if (size === 4) {
      const bits = view.getUint32(offset, little);
      if (/^(?:ARM64|AARCH64|183)$/i.test(arch) && kind === 0xc0000000) { result.bti = !!(bits & 1); result.pac = !!(bits & 2); }
      if (/^(?:X86_64|62)$/i.test(arch) && kind === 0xc0000002) { result.ibt = !!(bits & 1); result.shstk = !!(bits & 2); }
    }
    offset += Math.ceil(size / alignment) * alignment;
    if (offset > data.byteLength) throw new Error("Truncated GNU property padding");
  }
  return result;
}
