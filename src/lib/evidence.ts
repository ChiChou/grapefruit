import { existsSync } from "node:fs";
import { copyFile, realpath, writeFile } from "node:fs/promises";
import { constants } from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { toHAR } from "./har.ts";
import type { CapturedRequest } from "./store/nsurl.ts";

const tables = {
  hooks: "hooks", crypto: "crypto", http: "http_requests", nsurl: "nsurl_requests",
  jni: "jni", flutter: "flutter", xpc: "xpc_logs", privacy: "privacy", hermes: "hbc",
} as const;
const json = new Set(["extra", "backtrace", "args", "message", "data"]);
export const kinds = Object.keys(tables);
export interface Target { device: string; identifier: string }
export interface Query extends Target { limit?: number; before?: number; after?: number }

type Row = Record<string, unknown>;

function table(kind: string) {
  if (!Object.hasOwn(tables, kind)) throw new Error(`Unknown evidence kind: ${kind}. Choose ${kinds.join(", ")}`);
  return tables[kind as keyof typeof tables];
}

export function integer(value: unknown, name: string, max = Number.MAX_SAFE_INTEGER) {
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) throw new Error(`${name} must be an integer from 1 to ${max}`);
  return n;
}

function target(value: Target) {
  if (!value.device || !value.identifier) throw new Error("--device and --identifier (or --bundle) are required");
}

function decode(row: Row) {
  const result: Row = {};
  for (const [column, value] of Object.entries(row)) {
    if (column.endsWith("__length")) continue;
    const key = column.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
    const length = row[`${column}__length`];
    if (typeof length === "number" && length > 8192) {
      result[key] = { preview: String(value).slice(0, 2048), truncated: true, characters: length };
      continue;
    }
    if (json.has(column) && typeof value === "string") {
      try { result[key] = JSON.parse(value); continue; } catch { /* Preserve captured text. */ }
    }
    result[key] = value;
  }
  return result;
}

function preview(value: unknown): unknown {
  if (typeof value === "string" && value.length > 2048) return { preview: value.slice(0, 2048), truncated: true, characters: value.length };
  if (Array.isArray(value)) return value.slice(0, 50).map(preview).concat(value.length > 50 ? [{ truncated: true, items: value.length }] : []);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, preview(v)]));
  return value;
}

export class Evidence {
  #db?: DatabaseSync;
  #root: string;

  constructor(project: string) {
    this.#root = path.resolve(project, "data");
    const file = path.join(this.#root, "data.db");
    if (!existsSync(file)) return;
    this.#db = new DatabaseSync(file, { readOnly: true, allowExtension: false });
    this.#db.exec("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA busy_timeout = 5000");
  }

  close() { this.#db?.close(); }

  list(limit = 50) {
    integer(limit, "--limit", 1000);
    if (!this.#db) return { datasets: [], truncated: false };
    const sql = Object.entries(tables).map(([kind, name]) =>
      `SELECT '${kind}' AS kind, device_id AS device, identifier, count(*) AS records, max(id) AS latestId FROM ${name} GROUP BY device_id, identifier`,
    ).join(" UNION ALL ");
    const rows = this.#db.prepare(`${sql} ORDER BY device, identifier, kind LIMIT ?`).all(limit + 1);
    return { datasets: rows.slice(0, limit), truncated: rows.length > limit };
  }

  #rows(kind: string, query: Query, full = false) {
    const name = table(kind);
    target(query);
    const limit = integer(query.limit ?? 50, "--limit", 1000);
    if (query.before !== undefined) integer(query.before, "--before");
    if (query.after !== undefined) integer(query.after, "--after");
    const clauses = ["device_id = ?", "identifier = ?"];
    const args: SQLInputValue[] = [query.device, query.identifier];
    if (query.before !== undefined) { clauses.push("id < ?"); args.push(query.before); }
    if (query.after !== undefined) { clauses.push("id > ?"); args.push(query.after); }
    if (!this.#db) return { rows: [] as Row[], limit };
    const columns = this.#db.prepare(`PRAGMA table_info(${name})`).all();
    if (!columns.length) throw new Error(`Evidence table ${name} is missing; update the project database using IGF`);
    const select = columns.map((col) => {
      const column = String(col.name);
      // Column names come from the local schema; quote them as SQLite identifiers.
      const quoted = `"${column.replaceAll('"', '""')}"`;
      if (col.type === "BLOB") return `length(${quoted}) AS "${column}Bytes"`;
      return !full && col.type === "TEXT"
        ? `substr(${quoted}, 1, 8192) AS ${quoted}, length(${quoted}) AS "${column.replaceAll('"', '""')}__length"`
        : quoted;
    }).join(", ");
    const rows = this.#db.prepare(`SELECT ${select} FROM ${name} WHERE ${clauses.join(" AND ")} ORDER BY id DESC LIMIT ?`).all(...args, limit + 1);
    return { rows, limit };
  }

  query(kind: string, query: Query) {
    const { rows, limit } = this.#rows(kind, query);
    const records: unknown[] = [];
    let bytes = 0;
    for (const row of rows.slice(0, limit)) {
      const record = preview(decode(row));
      const size = Buffer.byteLength(JSON.stringify(record));
      if (records.length && bytes + size > 256 * 1024) break;
      records.push(record);
      bytes += size;
    }
    return {
      kind, device: query.device, identifier: query.identifier,
      records, nextBefore: rows.length > records.length && records.length ? rows[records.length - 1].id : null,
      preview: true,
    };
  }

  firebase(selection: Query) {
    target(selection);
    const before = selection.before === undefined ? null : integer(selection.before, "--before");
    const after = selection.after === undefined ? null : integer(selection.after, "--after");
    const operations = { doc: 0, query: 0, set: 0, update: 0, unknown: 0 };
    let filteredQueries = 0;
    let records = 0;
    const rows = this.#db?.prepare(`
      SELECT CASE WHEN json_valid(extra) THEN json_extract(extra, '$.op') END AS op,
             CASE WHEN json_valid(extra) THEN json_array_length(extra, '$.whereClauses') END AS filters
      FROM hooks WHERE category = 'firebase' AND device_id = ? AND identifier = ?
        AND (? IS NULL OR id < ?) AND (? IS NULL OR id > ?)
    `).iterate(selection.device, selection.identifier, before, before, after, after);
    for (const { op, filters } of rows ?? []) {
      records++;
      if (op === "query" && Number(filters) > 0) filteredQueries++;
      if (op === "doc" || op === "query" || op === "set" || op === "update") operations[op]++;
      else operations.unknown++;
    }
    return { records, operations, filteredQueries };
  }

  async export(kind: string, query: Query, output: string, format = "json") {
    if (!output) throw new Error("--output is required");
    if (format !== "json" && format !== "har") throw new Error("--format must be json or har");
    if (format === "har" && kind !== "http" && kind !== "nsurl") throw new Error("HAR export requires http or nsurl evidence");
    const { rows, limit } = this.#rows(kind, query, true);
    const selected = rows.slice(0, limit);
    const nextBefore = rows.length > limit ? selected.at(-1)!.id : null;
    let content: unknown = { kind, records: selected.map(decode), nextBefore };
    if (format === "har") {
      const requests = await Promise.all(selected.map(async (row) => {
        const request = JSON.parse(String(row.data)) as CapturedRequest;
        // Export only the attachment recorded by the host, never a payload-supplied path.
        request.attachment = row.attachment ? await this.#attachment(String(row.attachment)) : null;
        return request;
      }));
      content = await toHAR(requests);
    }
    const file = path.resolve(output);
    await writeFile(file, JSON.stringify(content, null, 2) + "\n", { flag: "wx" });
    return { path: file, records: selected.length, nextBefore };
  }

  async #attachment(file: string) {
    const root = await realpath(this.#root);
    const resolved = await realpath(file);
    const rel = path.relative(root, resolved);
    if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) throw new Error("Attachment is outside the project data directory");
    return resolved;
  }

  async attachment(kind: string, selection: Target, id: number, output: string) {
    const name = table(kind);
    target(selection);
    integer(id, "--id");
    if (!output) throw new Error("--output is required");
    if (!["http", "nsurl", "crypto", "hermes"].includes(kind)) throw new Error(`No binary attachments for ${kind}`);
    const row = this.#db?.prepare(`SELECT * FROM ${name} WHERE device_id = ? AND identifier = ? AND id = ?`).get(selection.device, selection.identifier, id);
    if (!row) throw new Error("Evidence record not found");
    const file = path.resolve(output);
    if (kind === "http" || kind === "nsurl") {
      if (!row.attachment) throw new Error("Record has no attachment");
      await copyFile(await this.#attachment(String(row.attachment)), file, constants.COPYFILE_EXCL);
    } else {
      if (!(row.data instanceof Uint8Array)) throw new Error("Record has no binary data");
      await writeFile(file, row.data, { flag: "wx" });
    }
    return { path: file, kind, id };
  }
}
