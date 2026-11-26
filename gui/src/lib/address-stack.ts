export interface Band { id: string; name: string; start: string; size: number; protection: string }
export interface Entry { id: string; item?: Band; start: bigint; end: bigint; top: number; height: number; overlap: boolean; index: number }
export const minimum = 44;
export const gapHeight = 28;
export function layout(items: Band[], viewport: number, zoom: number) {
  const ordered = items.filter((item) => Number.isSafeInteger(item.size) && item.size >= 0).map((item) => ({ item, start: BigInt(item.start), end: BigInt(item.start) + BigInt(item.size) })).sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
  const total = ordered.reduce((sum, entry) => sum + BigInt(entry.item.size), 0n);
  const budget = Math.min(1_000_000, Math.max(1, viewport) * Math.max(0, zoom));
  const entries: Entry[] = [];
  let top = 0, previous: bigint | undefined;
  ordered.forEach(({ item, start, end }, index) => {
    if (previous !== undefined && start > previous) {
      entries.push({ id: `gap:${previous}:${start}`, start: previous, end: start, top, height: gapHeight, overlap: false, index: -1 });
      top += gapHeight;
    }
    const fraction = total ? Number(BigInt(item.size) * 1_000_000n / total) / 1_000_000 : 0;
    const height = minimum + fraction * budget;
    entries.push({ id: item.id, item, start, end, top, height, overlap: previous !== undefined && start < previous, index });
    top += height;
    previous = previous === undefined || end > previous ? end : previous;
  });
  return { entries, height: top, total };
}
