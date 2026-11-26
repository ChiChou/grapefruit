import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "../src/lib/keyed-archive.ts";
import { expand, layout, limit, edgeLimit, neighbors } from "../src/lib/archive-graph.ts";

const uid = (id: number) => ({ "CF$UID": id });
const archive = (objects: unknown[]) => inspect({ $archiver: "NSKeyedArchiver", $version: 100000, $top: { root: uid(1) }, $objects: ["$null", ...objects] });

test("layout preserves shared identity, labeled cycles and optional class metadata", () => {
  const data = archive([{ $class: uid(3), child: uid(2), alias: uid(2), self: uid(1) }, { parent: uid(1) }, { $classname: "Model" }]);
  assert.deepEqual(neighbors(data, 1, false), [2]);
  assert.deepEqual(neighbors(data, 1, true), [3, 2]);
  const graph = layout(data, [1, 2, 3], false);
  assert.equal(graph.nodes.length, 2);
  assert.equal(graph.edges.length, 3);
  assert.deepEqual(graph.edges.find((edge) => edge.from === 1 && edge.to === 2)?.labels, ["child", "alias"]);
  assert.equal(graph.edges.find((edge) => edge.from === 1 && edge.to === 1)?.cycle, true);
  for (const edge of graph.edges) for (const point of edge.points) assert.ok(Number.isFinite(point.x) && Number.isFinite(point.y));
  assert.equal(layout(data, [1, 2, 3], true).nodes.length, 3);
});

test("high fanout expands in bounded steps and dense graphs cap edges", () => {
  const data = archive(Array.from({ length: 500 }, (_, id) => ({ refs: Array.from({ length: id === 0 ? 500 : 40 }, (_, next) => uid((id + next) % 500 + 1)), id })));
  let ids = expand(data, [1], 1, false);
  assert.equal(ids.length, 21);
  for (let i = 0; i < 25; i++) ids = expand(data, ids, 1, false);
  assert.equal(ids.length, limit);
  assert.equal(new Set(ids).size, limit);
  const graph = layout(data, ids, false);
  assert.equal(graph.edges.length, edgeLimit);
  assert.ok(graph.omitted > 0);
  assert.ok(graph.nodes.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y)));
});

