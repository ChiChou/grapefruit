export interface Event {
  id: string;
  kind: "request" | "hook";
  start: number;
  end: number;
  title: string;
  detail: Record<string, unknown>;
  incomplete?: boolean;
  failed?: boolean;
}
const valid = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= 8640000000000000;

export function events(requests: Record<string, unknown>[], hooks: Record<string, unknown>[], offset = 0) {
  const items: Event[] = [];
  let invalid = 0;
  for (const record of requests) {
    if (!valid(record.startTime) || !valid(record.startTime + offset)) { invalid++; continue; }
    const complete = valid(record.endTime) && record.endTime >= record.startTime && valid(record.endTime + offset);
    items.push({ id: `request:${record.id}`, kind: "request", start: record.startTime + offset, end: complete ? (record.endTime as number) + offset : record.startTime + offset, title: `${record.method ?? ""} ${record.url ?? ""}`.trim(), detail: record, incomplete: !complete, failed: !!record.error || Number(record.statusCode) >= 400 });
  }
  for (const record of hooks) {
    const time = typeof record.timestamp === "string" ? Date.parse(record.timestamp) : NaN;
    if (!valid(time)) { invalid++; continue; }
    items.push({ id: `hook:${record.id}`, kind: "hook", start: time, end: time, title: `${record.symbol ?? "Unknown"} / ${record.direction ?? ""}`, detail: record });
  }
  items.sort((a, b) => a.start - b.start || a.id.localeCompare(b.id));
  return { items, invalid };
}

export function extent(items: Event[]): [number, number] {
  if (!items.length) return [0, 1];
  let start = Infinity, end = -Infinity;
  for (const item of items) { start = Math.min(start, item.start); end = Math.max(end, item.end); }
  return [start, Math.max(start + 1, end)];
}

export function intersects(item: Event, start: number, end: number) {
  return item.end >= start && item.start <= end;
}
