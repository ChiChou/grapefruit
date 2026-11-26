export interface Region {
  base: string;
  size: number;
  protection: string;
  module?: string;
  modulePath?: string;
  file?: { path: string; offset: number; size: number };
}
export interface Segment { region: Region; start: bigint; end: bigint }
export interface Window { start: bigint; end: bigint }

export function layout(regions: Region[]) {
  let total = 0n;
  const items: Segment[] = [...regions].sort((a, b) => BigInt(a.base) < BigInt(b.base) ? -1 : 1).map((region) => {
    const start = total;
    total += BigInt(region.size);
    return { region, start, end: total };
  });
  return { items, total };
}

export function hit(items: Segment[], offset: bigint) {
  let low = 0, high = items.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    if (items[mid].end <= offset) low = mid + 1;
    else high = mid;
  }
  const item = items[low];
  return item && item.start <= offset ? item : undefined;
}

export function windowAt(start: bigint, span: bigint, total: bigint): Window {
  if (total <= 0n) return { start: 0n, end: 0n };
  const size = span < 1n ? 1n : span > total ? total : span;
  const left = start < 0n ? 0n : start + size > total ? total - size : start;
  return { start: left, end: left + size };
}

export function fraction(value: bigint, total: bigint) {
  return total ? Number(value * 1000000n / total) / 1000000 : 0;
}

export function bytes(value: number | bigint) {
  const n = Number(value);
  const unit = n >= 1024 ** 3 ? 3 : n >= 1024 ** 2 ? 2 : n >= 1024 ? 1 : 0;
  return `${(n / 1024 ** unit).toLocaleString(undefined, { maximumFractionDigits: unit ? 1 : 0 })} ${["B", "KiB", "MiB", "GiB"][unit]}`;
}

export function color(protection: string) {
  return protection.includes("x") ? protection.includes("w") ? "#c084fc" : "#f59e0b" : protection.includes("w") ? "#34d399" : protection.includes("r") ? "#60a5fa" : "#71717a";
}
