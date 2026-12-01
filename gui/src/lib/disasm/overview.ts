export function entropy(bytes: Uint8Array, count = 100) {
  if (!bytes.length) return [];
  const size = Math.max(1, Math.ceil(bytes.length / count));
  const values: number[] = [];
  for (let offset = 0; offset < bytes.length; offset += size) {
    const chunk = bytes.subarray(offset, offset + size), counts = new Uint32Array(256);
    for (const byte of chunk) counts[byte]++;
    values.push(counts.reduce((sum, n) => n ? sum - (n / chunk.length) * Math.log2(n / chunk.length) : sum, 0));
  }
  return values;
}

export function format(data: ArrayBuffer) {
  if (data.byteLength < 4) return "Unknown";
  const magic = new DataView(data).getUint32(0, true);
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return "Mach-O";
  if (magic === 0x464c457f) return "ELF";
  if ((magic & 0xffff) === 0x5a4d) return "PE";
  return "Unknown";
}
