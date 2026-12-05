import type { Report } from "../../../../agent/src/common/checksec/types";
export type { Check, Report } from "../../../../agent/src/common/checksec/types";
export interface Row { id: string; name: string; format: "Mach-O" | "ELF" | "Unknown"; report?: Report; error?: string; unsupported?: boolean }
export interface Progress { done: number; total: number; current?: string; row?: Row; complete?: boolean; error?: string }
export function format(data: ArrayBuffer): "Mach-O" | "ELF" | undefined {
  if (data.byteLength < 4) return;
  const view = new DataView(data);
  const magic = view.getUint32(0);
  if (magic === 0x7f454c46) return "ELF";
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return "Mach-O";
  if ([0xcafebabe, 0xcafebabf, 0xbebafeca, 0xbfbafeca].includes(magic) && data.byteLength >= 12) {
    const little = magic === 0xbebafeca || magic === 0xbfbafeca;
    const count = view.getUint32(4, little);
    const cpu = view.getUint32(8, little) & 0x00ffffff;
    if (count > 0 && count <= 64 && [7, 12, 18].includes(cpu)) return "Mach-O";
  }
}
