import { test } from "node:test";
import assert from "node:assert/strict";
import { tree, filter, rows } from "../src/lib/java-tree.ts";

test("compacts package chains, sorts packages first and keeps class names intact", () => {
  const nodes = tree(["com.example.ui.Main$Inner", "com.example.ui.Main", "com.example.net.Client", "Default", "[Ljava.lang.String;", "com.example.ui.Main"]);
  assert.deepEqual(nodes.map((node) => node.name), ["com.example", "Default", "[Ljava.lang.String;"]);
  assert.deepEqual(nodes[0].children!.map((node) => node.name), ["net", "ui"]);
  assert.deepEqual(nodes[0].children![1].children!.map((node) => node.full), ["com.example.ui.Main", "com.example.ui.Main$Inner"]);
});

test("filters full names without losing ancestors and preserves expansion separately", () => {
  const nodes = tree(["com.example.ui.Main", "com.example.net.Client", "org.other.Widget"]);
  const expanded = new Set(["package:com.example"]);
  assert.deepEqual(rows(nodes, expanded).map((row) => row.node.name), ["com.example", "net", "ui", "org.other"]);
  const matches = filter(nodes, " UI.MAIN ");
  const found = rows(matches, expanded, true);
  assert.deepEqual(found.map((row) => row.node.name), ["com.example", "ui", "Main"]);
  assert.equal(found[2].parent, "package:com.example.ui");
  assert.equal(found[2].depth, 3);
  assert.equal(rows(matches, expanded, true, new Set(["package:com.example"])).length, 1);
  assert.equal(rows(nodes, expanded).length, 4);
  assert.deepEqual(filter(nodes, "missing"), []);
});
