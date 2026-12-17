import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";

export async function summarize(lines: AsyncIterable<string> | Iterable<string>, limit: number) {
  let interval: number | null = null;
  let coverage = "";
  let columns: string[] | undefined;
  let skipped = 0;
  let rows = 0;
  const groups = new Map<string, { call: string; calls: number; recorded: number; cpuMicros: number; maxLatencyMicros: number; exceptions: number }>();
  for await (const line of lines) {
    const sample = /^Sampling interval period: (\d+)/.exec(line);
    if (sample) interval = Number(sample[1]);
    if (line.startsWith("Per-UID raw data")) {
      const start = line.lastIndexOf("(");
      coverage = line.slice(0, start).trim();
      columns = line.slice(start + 1, line.lastIndexOf(")")).split(",").map(key => key.trim());
      for (const key of ["call_desc", "call_count", "recorded_call_count", "cpu_time_micros", "max_latency_time_micros", "exception_count"]) {
        if (!columns.includes(key)) throw new Error("Missing Binder statistics column: " + key);
      }
      continue;
    }
    if (!columns) continue;
    if (line.startsWith("Per-UID Summary")) break;
    if (!line.trim()) continue;
    const values = line.split(",").map(value => value.trim());
    const field = (key: string) => values[columns!.indexOf(key)];
    const call = field("call_desc");
    const counts = ["call_count", "recorded_call_count", "cpu_time_micros", "max_latency_time_micros", "exception_count"].map(key => field(key));
    if (!call || values.length !== columns.length || counts.some(n => !/^\d+$/.test(n) || !Number.isSafeInteger(Number(n)))) {
      skipped++;
      continue;
    }
    rows++;
    const [calls, recorded, cpu, latency, exceptions] = counts.map(Number);
    const group = groups.get(call) ?? { call, calls: 0, recorded: 0, cpuMicros: 0, maxLatencyMicros: 0, exceptions: 0 };
    group.calls += calls;
    group.recorded += recorded;
    group.cpuMicros += cpu;
    group.maxLatencyMicros = Math.max(group.maxLatencyMicros, latency);
    group.exceptions += exceptions;
    groups.set(call, group);
  }
  if (!columns) throw new Error("Expected an Android binder_calls_stats dump with Per-UID raw data");
  const ranked = [...groups.values()].sort((a, b) => b.cpuMicros - a.cpuMicros || b.calls - a.calls || a.call.localeCompare(b.call));
  return { interval, coverage, rows, skipped, truncated: ranked.length > limit, operations: ranked.slice(0, limit) };
}

export function inspect(file: string, limit: number) {
  const input = createReadStream(file, "utf8");
  return summarize(createInterface({ input, crlfDelay: Infinity }), limit).finally(() => input.destroy());
}
