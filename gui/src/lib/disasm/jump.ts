import { hex } from "./range.ts";

export function jump(input: string, current: string, start: bigint, end: bigint, alignment = 4) {
  const match = /^([+-]?)(?:0x)?([\da-f]+)$/i.exec(input.trim());
  if (!match) throw new Error("Enter a hex address or a signed hex offset, such as 0x1000, +20, or -0x10.");
  const value = BigInt(`0x${match[2]}`);
  const address = match[1] ? BigInt(current) + (match[1] === "-" ? -value : value) : value;
  if (address < start || address >= end) throw new Error(`Address must be within this module: ${hex(start)}–${hex(end - 1n)}.`);
  if (address % BigInt(alignment)) throw new Error(`Instruction addresses must be aligned to ${alignment} bytes.`);
  return hex(address);
}
