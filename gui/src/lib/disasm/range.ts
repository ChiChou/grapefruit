import type { Bounds, Headers } from "./types.ts";
export const hex = (n: bigint) => `0x${n.toString(16)}`;
export function bounds(address: string, origin: bigint, image: Headers | undefined, mapping: { base: string; size: number } | null, fallback: number): Bounds {
  const pc = BigInt(address);
  const regions = image ? (image.segments.length ? image.segments : image.sections) : [];
  for (const region of regions) {
    const start = BigInt(region.address) + origin - BigInt(image!.base);
    const end = start + BigInt(region.size);
    if (pc >= start && pc < end) return { start: hex((start + 3n) & ~3n), end: hex(end & ~3n), name: region.name };
  }
  const start = mapping ? BigInt(mapping.base) : pc;
  const end = mapping ? start + BigInt(mapping.size) : pc + BigInt(fallback);
  return { start: hex((start + 3n) & ~3n), end: hex(end & ~3n), name: "Memory" };
}
