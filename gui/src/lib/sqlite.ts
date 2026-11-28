import type { Cell, Schema } from "@agent/common/sqlite";
import type { Archive } from "./keyed-archive";
export function display(cell: Cell) { return cell.kind === "null" ? "NULL" : cell.kind === "blob" ? `X'${cell.value}'` : cell.value; }
export function blob(cell: Cell) {
  if (cell.kind !== "blob") return new Uint8Array();
  const bytes = new Uint8Array(cell.value.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(cell.value.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}
export function csv(columns: string[], rows: Cell[][]) {
  const escape = (text: string) => `"${text.replace(/"/g, '""')}"`;
  return [columns, ...rows.map((row) => row.map(display))].map((row) => row.map(escape).join(",")).join("\r\n");
}
export function graph(schema: Schema[]): Archive {
  const index = new Map(schema.map((item, i) => [item.name, i]));
  const nodes = schema.map((item, id) => ({ id, type: item.name, summary: `${item.kind} / ${item.columns.length} columns`, incoming: [] as number[], fields: item.keys.map((key) => ({ name: `${key.from} / ${key.to ?? "primary key"}`, value: key.onDelete, target: index.get(key.table) })) }));
  for (const node of nodes) for (const field of node.fields) if (field.target !== undefined) nodes[field.target].incoming.push(node.id);
  return { nodes, edges: nodes.reduce((sum, node) => sum + node.fields.length, 0), cycles: 0, issues: [], roots: [] };
}
