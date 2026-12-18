export const read = 'typeof globalThis.__igfBridgeReport === "function" ? globalThis.__igfBridgeReport() : ""';

type Entry = { framework: string; name: string; direction: "in" | "out"; calls: number };
type Invocation = { id: number; seq: number; time: number; threw: boolean };

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function label(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 120 && !/\p{Cc}/u.test(value);
}

export function parse(raw: unknown, android: boolean) {
  const invalid = new Error("Invalid bridge report");
  if (typeof raw !== "string" || raw.length > 512000) throw invalid;
  const text = android ? JSON.parse(raw) : raw;
  if (text === "") return null;
  if (typeof text !== "string") throw invalid;
  const report = JSON.parse(text);
  if (report?.version !== 1 || !Array.isArray(report.interfaces) || report.interfaces.length > 256 ||
    !Array.isArray(report.events) || report.events.length > 200 || !count(report.sequence)) throw invalid;
  const interfaces: Entry[] = report.interfaces.map(({ framework, name, direction, calls }: Entry) => {
    if (!label(framework) || !label(name) || !["in", "out"].includes(direction) || !count(calls)) throw invalid;
    return { framework, name, direction, calls };
  });
  const sequence: number = report.sequence;
  if (interfaces.reduce((sum, item) => sum + item.calls, 0) !== sequence ||
    report.events.length !== Math.min(sequence, 200)) throw invalid;
  const events: Invocation[] = report.events.map(({ id, seq, time, threw }: Invocation, i: number) => {
    if (!count(id) || id >= interfaces.length || seq !== sequence - report.events.length + i + 1 ||
      !count(time) || time > 8640000000000000 || typeof threw !== "boolean") throw invalid;
    return { id, seq, time, threw };
  });
  return { interfaces, events: events.reverse(), sequence };
}
