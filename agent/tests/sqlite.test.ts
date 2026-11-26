import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stripTypeScriptTypes } from "node:module";
import { parameter, quote } from "../src/common/sqlite-value.ts";
const valueCode = stripTypeScriptTypes(readFileSync(new URL("../src/common/sqlite-value.ts", import.meta.url), "utf8"));
const valueUrl = `data:text/javascript;base64,${Buffer.from(valueCode).toString("base64")}`;
const source = stripTypeScriptTypes(readFileSync(new URL("../src/common/sqlite.ts", import.meta.url), "utf8")).replaceAll('"./sqlite-value.js"', JSON.stringify(valueUrl));
const api = await import(`data:text/javascript;base64,${Buffer.from(source).toString("base64")}`);
let connections = 0;
// Exercise the production SQL against SQLite, adapting only Frida's statement interface.
(globalThis as any).SqliteDatabase = { open(path: string, options: { flags: string[] }) {
  const db = new DatabaseSync(path, { readOnly: options.flags.includes("readonly") }); connections++;
  return { close() { db.close(); connections--; }, prepare(sql: string) {
    const statement = db.prepare(sql); statement.setReturnArrays(true); statement.setReadBigInts(true);
    const args: any[] = []; let iterator: Iterator<any> | undefined, types: string[] = [];
    return { bindNull(i: number) { args[i-1] = null; }, bindText(i: number, text: string) { args[i-1] = text; }, bindInteger(i: number, value: number) { args[i-1] = BigInt(value); }, bindFloat(i: number, value: number) { args[i-1] = value; }, bindBlob(i: number, value: ArrayBuffer) { args[i-1] = new Uint8Array(value); },
      get columnNames() { return statement.columns().map((col) => col.name); }, get declaredTypes() { return statement.columns().map((col) => col.type); }, get columnTypes() { return types; },
      step() { iterator ??= statement.iterate(...args); const next = iterator.next(); if (next.done) return null; types = next.value.map((value: unknown) => value === null ? "null" : typeof value === "bigint" ? "integer" : typeof value === "number" ? "real" : value instanceof Uint8Array ? "blob" : "text"); return next.value.map((value: any) => typeof value === "bigint" ? Number(value) : value instanceof Uint8Array ? value.buffer.slice(value.byteOffset, value.byteOffset+value.byteLength) : value); }, reset() { (iterator as any)?.return?.(); statement.close(); } };
  } };
} };
test("SQLite workbench pages exact integers and blobs, inspects relationships and commits atomically", () => {
  const dir = mkdtempSync(join(tmpdir(), "igf-sqlite-")), path = join(dir, "test.db");
  try {
    const db = new DatabaseSync(path);
    db.exec(`CREATE TABLE parent(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO parent VALUES(1,'one'); CREATE TABLE child(id INTEGER PRIMARY KEY, parent INTEGER REFERENCES parent(id), number INTEGER, value BLOB, note TEXT); INSERT INTO child VALUES(1,1,9223372036854775807,X'0001ff','old'),(2,1,42,NULL,'second'); CREATE VIEW names AS SELECT name FROM parent; CREATE TABLE "a""b"(id INTEGER PRIMARY KEY);`); db.close();
    assert.equal(api.schema(path).find((item: any) => item.name === "child").keys[0].table, "parent");
    const page = api.page(path, "child", { limit: 1 }); assert.equal(page.more, true); assert.equal(page.rows[0][2].value, "9223372036854775807"); assert.equal(page.rows[0][3].value, "0001ff");
    assert.equal(api.page(path, "child", { offset: 1 }).rows[0][0].value, "2");
    assert.equal(api.page(path, 'a"b').rows.length, 0);
    assert.equal(api.page(path, "names").editable, false);
    assert.equal(api.page(path, "child", { column: "note", filter: "'; DROP TABLE child; --" }).rows.length, 0);
    api.commit(path, "child", [{ before: page.rows[0], changes: [{ column: "note", value: { kind: "text", value: "new" } }] }]);
    assert.throws(() => api.commit(path, "child", [{ before: page.rows[0], changes: [{ column: "note", value: { kind: "text", value: "stale" } }] }]), /changed/);
    const rows = api.page(path, "child").rows;
    assert.throws(() => api.commit(path, "child", [{ before: rows[0], changes: [{ column: "note", value: { kind: "text", value: "rollback" } }] }, { before: rows[1], changes: [{ column: "parent", value: { kind: "integer", value: "999" } }] }]), /FOREIGN KEY/);
    assert.equal(api.page(path, "child").rows[0][4].value, "new");
    assert.throws(() => api.page(path, "child", { sort: "missing" }), /Unknown column/);
    const query = api.execute(path, "SELECT number FROM child", 1); assert.equal(query.more, true); assert.equal(query.rows[0][0].truncated, true);
    assert.throws(() => api.execute(path, "SELECT nonsense"));
    assert.equal(connections, 0);
  } finally { rmSync(dir, { recursive: true }); }
});
test("SQLite values validate lossless bindings and identifier quoting", () => {
  assert.equal(quote('one"two'), '"one""two"');
  assert.equal(parameter({ kind: "integer", value: "9223372036854775807" }).value, "9223372036854775807");
  for (const value of ["9223372036854775808", "-9223372036854775809", "1 OR 1"]) assert.throws(() => parameter({ kind: "integer", value }));
  assert.throws(() => parameter({ kind: "blob", value: "0" }));
  assert.throws(() => parameter({ kind: "text", value: "partial", truncated: true }));
});


test("SQLite edit conflicts are case-sensitive and wide row previews stay bounded", () => {
  const dir = mkdtempSync(join(tmpdir(), "igf-sqlite-bounds-")), path = join(dir, "test.db");
  try {
    const db = new DatabaseSync(path);
    db.exec("CREATE TABLE names(id INTEGER PRIMARY KEY, name TEXT COLLATE NOCASE); INSERT INTO names VALUES(1,'original')");
    const before = api.page(path, "names").rows[0];
    db.exec("UPDATE names SET name='ORIGINAL'");
    assert.throws(() => api.commit(path, "names", [{ before, changes: [{ column: "name", value: { kind: "text", value: "replacement" } }] }]), /changed/);
    db.exec(`CREATE TABLE wide(${Array.from({ length: 64 }, (_, i) => `col${i} BLOB`).join(",")}); INSERT INTO wide VALUES(${Array(64).fill("zeroblob(65536)").join(",")})`);
    db.close();
    const row = api.page(path, "wide").rows[0];
    assert.ok(row.every((value: any) => value.truncated));
    assert.ok(row.reduce((sum: number, value: any) => sum + value.value.length, 0) <= 1_000_000);
    assert.equal(connections, 0);
  } finally { rmSync(dir, { recursive: true }); }
});
