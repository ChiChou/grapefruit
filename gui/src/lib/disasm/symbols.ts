import type { SymbolEntry } from "./types.ts";

export function lookup(entries: SymbolEntry[], origin: bigint) {
  const sorted = entries.map((entry) => ({ ...entry, address: origin + BigInt(`0x${entry.offset}`) })).sort((a, b) => a.address < b.address ? -1 : a.address > b.address ? 1 : a.name.localeCompare(b.name));
  const exact = new Map(sorted.map((entry) => [`0x${entry.address.toString(16)}`, entry.name]));
  return {
    exact,
    functions: new Map(sorted.filter((entry) => entry.kind === "function").map((entry) => [`0x${entry.address.toString(16)}`, entry.name])),
    name(address: string) {
      const target = BigInt(address);
      let low = 0, high = sorted.length;
      while (low < high) { const mid = (low + high) >>> 1; if (sorted[mid].address <= target) low = mid + 1; else high = mid; }
      const entry = sorted[low - 1];
      if (!entry) return undefined;
      const offset = target - entry.address;
      if (offset === 0n) return entry.name;
      if (entry.size > 0 && offset < BigInt(entry.size)) return `${entry.name}+0x${offset.toString(16)}`;
      return undefined;
    },
  };
}

export function identifiers(names: Map<string, string>) {
  const identifiers = new Map<string, string>();
  const owners = new Map<string, string>();
  for (const [address, name] of names) {
    let label = name.replace(/[^\w$]/g, "_");
    if (!/^[a-zA-Z_$]/.test(label)) label = `symbol_${label}`;
    if (owners.has(label) && owners.get(label) !== address) label += `_${BigInt(address).toString(16)}`;
    owners.set(label, address); identifiers.set(BigInt(address).toString(16), label);
  }
  return identifiers;
}

export function symbolize(code: string, names: Map<string, string>) {
  const labels = identifiers(names);
  return code.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/[^\n]*|\/\*[\s\S]*?\*\/|\b(?:sub|FUN|func)_([\da-fA-F]+)\b/g, (match, address: string | undefined) => address ? labels.get(BigInt(`0x${address}`).toString(16)) ?? match : match);
}
