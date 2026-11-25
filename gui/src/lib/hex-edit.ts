import type { Patch } from "../../../agent/src/common/patch.ts";
export type { Patch };
export type Draft = Map<number, { before: number; after: number }>;

export function parse(text: string): Uint8Array {
  const hex = text.replace(/\s/g, "");
  if (!hex.length || hex.length % 2 || !/^[\da-f]+$/i.test(hex)) throw new Error("Enter complete hexadecimal byte pairs.");
  return Uint8Array.from(hex.match(/../g)!, (pair) => parseInt(pair, 16));
}

export function patches(draft: Draft): Patch[] {
  const result: Patch[] = [];
  for (const [offset, byte] of [...draft].sort(([a], [b]) => a - b)) {
    const last = result.at(-1);
    if (last && last.offset + last.after.length === offset) {
      last.before.push(byte.before); last.after.push(byte.after);
    } else result.push({ offset, before: [byte.before], after: [byte.after] });
  }
  return result;
}
