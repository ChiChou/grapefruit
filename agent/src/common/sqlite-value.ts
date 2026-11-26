export type Cell = { kind: "null" | "integer" | "real" | "text" | "blob"; value: string; truncated?: boolean };
export function quote(name: string) { return `"${name.replace(/"/g, '""')}"`; }
export function parameter(cell: Cell) {
  if (cell.truncated) throw new Error("A truncated value cannot be edited");
  if (cell.value.length > 131072) throw new Error("Cell exceeds the edit limit");
  switch (cell.kind) {
    case "null": return { sql: "?", value: null };
    case "integer": {
      if (!/^-?\d+$/.test(cell.value)) throw new Error("Invalid integer");
      const number = BigInt(cell.value);
      if (number < BigInt("-9223372036854775808") || number > BigInt("9223372036854775807")) throw new Error("Integer outside SQLite's signed 64-bit range");
      return { sql: "CAST(? AS INTEGER)", value: cell.value };
    }
    case "real":
      if (!cell.value.trim() || !Number.isFinite(Number(cell.value))) throw new Error("Invalid real number");
      return { sql: "?", value: Number(cell.value) };
    case "blob":
      if (!/^(?:[a-f\d]{2})*$/i.test(cell.value)) throw new Error("BLOB must contain pairs of hex digits");
      return { sql: "?", value: new Uint8Array(cell.value.match(/../g)?.map((byte) => parseInt(byte, 16)) ?? []).buffer };
    case "text": return { sql: "?", value: cell.value };
    default: throw new Error("Unknown cell type");
  }
}
export function cell(value: unknown, kind?: string): Cell {
  if (value === null || value === undefined) return { kind: "null", value: "" };
  if (value instanceof ArrayBuffer) {
    const bytes = new Uint8Array(value);
    return { kind: "blob", value: Array.from(bytes.subarray(0, 65536), (byte) => byte.toString(16).padStart(2, "0")).join(""), truncated: bytes.length > 65536 };
  }
  const text = String(value);
  if (kind === "integer") return { kind: "integer", value: text, truncated: typeof value === "number" && !Number.isSafeInteger(value) };
  return { kind: typeof value === "number" || kind === "real" ? "real" : "text", value: text.slice(0, 65536), truncated: text.length > 65536 };
}
