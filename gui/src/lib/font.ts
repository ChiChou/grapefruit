export function sample(data: ArrayBuffer): string {
  const fallback = "The quick brown fox jumps over the lazy dog\nABCDEFGHIJKLMNOPQRSTUVWXYZ\nabcdefghijklmnopqrstuvwxyz\n0123456789";
  try {
    const view = new DataView(data);
    const count = view.getUint16(4);
    if (count > 4096) return fallback;
    let cmap = 0;
    for (let i = 0; i < count; i++) {
      const pos = 12 + i * 16;
      if (view.getUint32(pos) === 0x636d6170) cmap = view.getUint32(pos + 8);
    }
    if (!cmap) return fallback;
    const points = new Set<number>();
    const add = (point: number) => { if (point >= 33 && point <= 0x10ffff && !(point >= 0xd800 && point <= 0xdfff) && points.size < 512) points.add(point); };
    const tables = Math.min(view.getUint16(cmap + 2), 128);
    for (let i = 0; i < tables; i++) {
      const record = cmap + 4 + i * 8, platform = view.getUint16(record);
      if (platform !== 0 && platform !== 3) continue;
      const pos = cmap + view.getUint32(record + 4), format = view.getUint16(pos);
      if (format === 12) {
        const groups = Math.min(view.getUint32(pos + 12), 100000);
        for (let g = 0; g < groups && points.size < 512; g++) {
          const base = pos + 16 + g * 12, start = view.getUint32(base), end = view.getUint32(base + 4), glyph = view.getUint32(base + 8);
          for (let cp = start; cp <= Math.min(end, 0x10ffff) && points.size < 512; cp++) if (glyph + cp - start) add(cp);
        }
      } else if (format === 4) {
        const segments = view.getUint16(pos + 6) / 2;
        if (segments > 32768) continue;
        for (let s = 0; s < segments && points.size < 512; s++) {
          const end = view.getUint16(pos + 14 + s * 2), start = view.getUint16(pos + 16 + segments * 2 + s * 2);
          const delta = view.getInt16(pos + 16 + segments * 4 + s * 2), at = pos + 16 + segments * 6 + s * 2, offset = view.getUint16(at);
          for (let cp = start; cp <= end && cp < 65535 && points.size < 512; cp++) {
            const glyph = offset ? view.getUint16(at + offset + (cp - start) * 2) : (cp + delta) & 65535;
            if (glyph) add(cp);
          }
        }
      }
    }
    if (!points.size) return fallback;
    if (Array.from("Thequickbrownfoxjumpsoverthelazydog").every((c) => points.has(c.codePointAt(0)!))) return fallback;
    return [...points].sort((a, b) => a - b).slice(0, 120).map((cp, i) => `${i && i % 24 === 0 ? "\n" : ""}${String.fromCodePoint(cp)} `).join("");
  } catch { return fallback; }
}
