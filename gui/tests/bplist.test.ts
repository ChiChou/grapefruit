import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parse } from "../src/lib/bplist.ts";
import { inspect } from "../src/lib/keyed-archive.ts";
import { model } from "../src/lib/core-data.ts";

test("binary Core Data UIDs resolve archive roots, classes and relationships", () => {
  const data = readFileSync(new URL("./fixtures/core-data.mom", import.meta.url));
  const archive = inspect(parse(Uint8Array.from(data).buffer));
  assert.equal(archive.roots[0].target, 1);
  assert.equal(archive.nodes[1].type, "NSManagedObjectModel");
  assert.ok(archive.edges > 0);
  assert.deepEqual(archive.issues, []);
  const result = model(archive)!;
  assert.deepEqual(result.entities.map((entity) => entity.name), ["Owner", "Item"]);
  assert.equal(result.entities[0].relationships[0].name, "items");
  assert.equal(result.entities[0].relationships[0].target, 1);
});
