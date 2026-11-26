import { quote, cell, parameter, type Cell } from "./sqlite-value.js";
export type { Cell } from "./sqlite-value.js";
export interface ColumnInfo { name: string; type: string; pk?: number; notNull?: boolean; defaultValue?: string | null; hidden?: number }
export interface ForeignKey { id: number; table: string; from: string; to: string | null; onUpdate: string; onDelete: string }
export interface Schema { name: string; kind: string; sql: string; columns: ColumnInfo[]; keys: ForeignKey[]; indexes: { name: string; sql: string | null }[] }
export interface DumpResult { header: ColumnInfo[]; data: unknown[][] }
export interface QueryResult { columns: string[]; types: string[]; data: unknown[][] }
export interface Result { columns: string[]; types: string[]; rows: Cell[][]; more: boolean; elapsed: number }
export interface Page extends Result { editable: boolean; offset: number }
export interface Edit { before: Cell[]; changes: { column: string; value: Cell }[] }

class Database {
  private db: SqliteDatabase;
  constructor(path: string, write = false) { this.db = SqliteDatabase.open(path, { flags: write ? ["readwrite"] : ["readonly"] }); }
  prepare(sql: string, args: unknown[] = []) {
    const statement = this.db.prepare(sql);
    args.forEach((arg, i) => {
      if (arg === null || arg === undefined) statement.bindNull(i + 1);
      else if (arg instanceof ArrayBuffer) statement.bindBlob(i + 1, arg);
      else if (typeof arg === "number") Number.isInteger(arg) ? statement.bindInteger(i + 1, arg) : statement.bindFloat(i + 1, arg);
      else statement.bindText(i + 1, String(arg));
    });
    return statement;
  }
  rows(sql: string, args: unknown[] = [], limit = 5000): unknown[][] {
    const statement = this.prepare(sql, args), rows: unknown[][] = [];
    try { for (let row; (row = statement.step()) !== null;) { if (rows.length >= limit) throw new Error("Schema exceeds the inspection limit"); rows.push(row); } }
    finally { statement.reset(); }
    return rows;
  }
  close() { this.db.close(); }
}
function using<T>(path: string, fn: (db: Database) => T, write = false): T {
  const db = new Database(path, write);
  try { return fn(db); } finally { db.close(); }
}
function columns(db: Database, table: string): ColumnInfo[] {
  return db.rows(`PRAGMA table_xinfo(${quote(table)})`).map((row) => ({ name: String(row[1]), type: String(row[2]), notNull: !!row[3], defaultValue: row[4] === null ? null : String(row[4]), pk: Number(row[5]), hidden: Number(row[6] ?? 0) }));
}
function objects(db: Database) { return db.rows("SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"); }
function describe(db: Database, name: string): Schema {
  const item = db.rows("SELECT name, type, sql FROM sqlite_master WHERE name = ? AND type IN ('table', 'view')", [name])[0];
  if (!item) throw new Error("Table or view no longer exists");
  return { name, kind: String(item[1]), sql: String(item[2] ?? ""), columns: columns(db, name),
    keys: db.rows(`PRAGMA foreign_key_list(${quote(name)})`).map((row) => ({ id: Number(row[0]), table: String(row[2]), from: String(row[3]), to: row[4] === null ? null : String(row[4]), onUpdate: String(row[5]), onDelete: String(row[6]) })),
    indexes: db.rows("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? ORDER BY name", [name]).map((row) => ({ name: String(row[0]), sql: row[1] === null ? null : String(row[1]) })) };
}
export function schema(path: string) {
  return using(path, (db) => objects(db).map((item) => describe(db, String(item[0]))));
}
export function tables(path: string) { return using(path, (db) => objects(db).map((item) => String(item[0]))); }

export function page(path: string, table: string, options: { offset?: number; limit?: number; sort?: string; desc?: boolean; column?: string; filter?: string } = {}): Page {
  const start = Date.now();
  const limit = Math.min(500, Math.max(1, Math.floor(options.limit || 100))), offset = Math.max(0, Math.floor(options.offset || 0));
  if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(limit)) throw new Error("Invalid page");
  return using(path, (db) => {
    const meta = describe(db, table), cols = meta.columns.filter((col) => col.hidden !== 1);
    const names = cols.map((col) => col.name);
    if (options.sort && !names.includes(options.sort) || options.column && !names.includes(options.column)) throw new Error("Unknown column");
    const cellLimit = Math.max(1, Math.min(65536, Math.floor(500_000 / cols.length)));
    const expressions = cols.flatMap(({ name }) => { const id = quote(name); return [`CASE WHEN typeof(${id}) = 'integer' THEN CAST(${id} AS TEXT) WHEN typeof(${id}) IN ('blob', 'text') THEN substr(${id}, 1, ${cellLimit}) ELSE ${id} END`, `typeof(${id})`, `CASE WHEN typeof(${id}) IN ('blob', 'text') THEN length(${id}) ELSE 0 END`]; });
    const args: unknown[] = [];
    let where = "";
    if (options.column && options.filter) { where = ` WHERE instr(CAST(${quote(options.column)} AS TEXT), ?) > 0`; args.push(options.filter); }
    const order = options.sort ? `${quote(options.sort)} ${options.desc ? "DESC" : "ASC"}` : cols.filter((col) => col.pk).sort((a,b) => a.pk! - b.pk!).map((col) => quote(col.name)).join(", ");
    const statement = db.prepare(`SELECT ${expressions.join(", ")} FROM ${quote(table)}${where}${order ? ` ORDER BY ${order}` : ""} LIMIT ? OFFSET ?`, [...args, limit + 1, offset]);
    const rows: Cell[][] = []; let more = false, size = 0;
    try { for (let row; (row = statement.step()) !== null;) {
      if (rows.length >= limit || size > 2_000_000) { more = true; break; }
      rows.push(cols.map((_, i) => { const value = cell(row[i*3], String(row[i*3+1])); if (Number(row[i*3+2]) > cellLimit) value.truncated = true; size += value.value.length; return value; }));
    } } finally { statement.reset(); }
    return { columns: names, types: cols.map((col) => col.type), rows, more, offset, editable: meta.kind === "table" && cols.some((col) => col.pk) && !/CREATE\s+VIRTUAL\s+TABLE/i.test(meta.sql), elapsed: Date.now()-start };
  });
}
export function execute(path: string, sql: string, limit = 500): Result {
  if (!sql.trim() || sql.length > 1_000_000) throw new Error("Enter a SQL statement under 1 MB");
  limit = Math.min(1000, Math.max(1, Math.floor(limit || 500)));
  const start = Date.now();
  return using(path, (db) => {
    const statement = db.prepare(sql), rows: Cell[][] = [];
    let more = false, size = 0;
    try { for (let row; (row = statement.step()) !== null;) {
      if (rows.length >= limit || size > 2_000_000) { more = true; break; }
      rows.push(row.map((item: unknown, i: number) => { const value = cell(item, statement.columnTypes?.[i]); size += value.value.length; return value; }));
    }
    return { columns: statement.columnNames ?? rows[0]?.map((_, i) => `col${i}`) ?? [], types: statement.declaredTypes?.map((type) => type ?? "") ?? [], rows, more, elapsed: Date.now()-start };
    } finally { statement.reset(); }
  }, true);
}
export function commit(path: string, table: string, edits: Edit[]) {
  if (!Array.isArray(edits) || !edits.length || edits.length > 100) throw new Error("Commit between 1 and 100 rows");
  return using(path, (db) => {
    db.rows("PRAGMA busy_timeout = 1000");
    db.rows("PRAGMA foreign_keys = ON");
    db.rows("BEGIN IMMEDIATE");
    try {
      const meta = describe(db, table), cols = meta.columns.filter((col) => col.hidden !== 1);
      if (meta.kind !== "table" || !cols.some((col) => col.pk) || /CREATE\s+VIRTUAL\s+TABLE/i.test(meta.sql)) throw new Error("Editing requires an ordinary table with a primary key");
      for (const edit of edits) {
        if (edit.before.length !== cols.length || !edit.changes.length || edit.changes.length > cols.length) throw new Error("Invalid row edit");
        if (cols.some((col,i) => col.pk && edit.before[i].kind === "null")) throw new Error("Cannot identify a row with a NULL primary key");
        const args: unknown[] = [];
        const bind = (value: Cell) => { const param = parameter(value); args.push(param.value); return param.sql; };
        const changed = new Set<string>();
        const set = edit.changes.map(({ column, value }) => {
          const col = cols.find((col) => col.name === column);
          if (!col || col.hidden || changed.has(column)) throw new Error("Column cannot be edited");
          changed.add(column); return `${quote(column)} = ${bind(value)}`;
        });
        const where = cols.map((col, i) => `${quote(col.name)} COLLATE BINARY IS ${bind(edit.before[i])} AND typeof(${quote(col.name)}) = '${edit.before[i].kind === "real" ? "real" : edit.before[i].kind}'`);
        db.rows(`UPDATE ${quote(table)} SET ${set.join(", ")} WHERE ${where.join(" AND ")}`, args);
        const count = Number(db.rows("SELECT changes()")[0][0]);
        if (count !== 1) throw new Error("Row changed or disappeared since loading. Revert and reload before trying again.");
      }
      db.rows("COMMIT"); return { updated: edits.length };
    } catch (error) { db.rows("ROLLBACK"); throw error; }
  }, true);
}
function legacy(value: Cell) {
  if (value.kind === "null") return null;
  if (value.kind === "blob") return `X'${value.value}${value.truncated ? "…" : ""}'`;
  if (value.kind === "real" || value.kind === "integer" && Number.isSafeInteger(Number(value.value))) return Number(value.value);
  return value.value;
}
export function dump(path: string, table: string): DumpResult {
  const result = page(path, table, { limit: 500 });
  return { header: result.columns.map((name, i) => ({ name, type: result.types[i] })), data: result.rows.map((row) => row.map(legacy)) };
}
export function query(path: string, sql: string): QueryResult {
  const result = execute(path, sql);
  return { columns: result.columns, types: result.types, data: result.rows.map((row) => row.map(legacy)) };
}
