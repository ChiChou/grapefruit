import { test } from "node:test";
import assert from "node:assert/strict";
import { tree } from "../src/common/class-tree.ts";

test("compact inheritance preserves roots, shared parents and ancestors outside the initial list", () => {
  const parents: Record<string, string | null> = { Child: "Parent", Sibling: "Parent", Parent: "Root", Root: null, Other: null };
  const result = tree(["Child", "Sibling", "Other"], (name) => parents[name]);
  assert.deepEqual(result.names, ["Child", "Sibling", "Other", "Parent", "Root"]);
  assert.deepEqual(result.parents, [3, 3, -1, 4, -1]);
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result);
});

test("large inheritance captures visit each class once without recursive traversal", () => {
  const names = Array.from({ length: 50000 }, (_, i) => `FixtureClass${i}`);
  let visits = 0;
  const result = tree(names, (name) => { visits++; const id = Number(name.slice(12)); return id === 0 ? null : `FixtureClass${id - 1}`; });
  assert.equal(visits, 50000);
  assert.equal(result.parents.length, 50000);
  assert.equal(result.parents[49999], 49998);
  const previous = Object.fromEntries(names.map((name, i) => [name, i ? names[i - 1] : null]));
  const compactBytes = Buffer.byteLength(JSON.stringify(result));
  const previousBytes = Buffer.byteLength(JSON.stringify(previous));
  assert.ok(compactBytes < previousBytes);
  console.log(JSON.stringify({ classes: names.length, compactBytes, previousBytes }));
});
