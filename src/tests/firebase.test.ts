import assert from "node:assert/strict";
import { test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Evidence } from "../lib/evidence.ts";

test("summarizes only matching Firestore metadata and never prints payloads", t => {
  const root = mkdtempSync(join(tmpdir(), "igf-fire-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const target = { device: "phone", identifier: "app" };
  assert.equal(new Evidence(root).firebase(target).records, 0);
  mkdirSync(join(root, "data"));
  const db = new DatabaseSync(join(root, "data/data.db"));
  db.exec("CREATE TABLE hooks(id INTEGER PRIMARY KEY, category TEXT, device_id TEXT, identifier TEXT, extra TEXT)");
  const add = db.prepare("INSERT INTO hooks VALUES(NULL, ?, ?, ?, ?)");
  for (const op of ["doc", "set", "update", "query", "unknown", "constructor"])
    add.run("firebase", "phone", "app", JSON.stringify({ op, path: "secret", whereClauses: [{ value: "private" }] }));
  add.run("firebase", "phone", "app", "{");
  add.run("firebase", "other", "app", null);
  add.run("firebase", "phone", "other", null);
  add.run("other", "phone", "app", null);
  db.close();
  const evidence = new Evidence(root);
  try {
    assert.deepEqual(evidence.firebase(target), {
      records: 7, operations: { doc: 1, set: 1, update: 1, query: 1, unknown: 3 }, filteredQueries: 1,
    });
    assert.equal(evidence.firebase({ ...target, before: 4, after: 1 }).records, 2);
    assert.throws(() => evidence.firebase({ ...target, device: "" }), /device/);
  } finally { evidence.close(); }
});
