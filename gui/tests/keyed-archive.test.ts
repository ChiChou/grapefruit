import { test } from "node:test";
import assert from "node:assert/strict";
import { behaviors, inspect, limits, type Archive } from "../src/lib/keyed-archive.ts";

const uid = (id: number) => ({ "CF$UID": id });
const archive = (objects: unknown[]) => ({ $archiver: "NSKeyedArchiver", $version: 100000, $top: { root: uid(1) }, $objects: ["$null", ...objects] });

test("reference traversal preserves identity and distinguishes cycles from shared objects", () => {
  const result = inspect(archive([{ child: uid(2), shared: uid(3), self: uid(1) }, { shared: uid(3), parent: uid(1) }, "shared"]));
  assert.equal(result.cycles, 2);
  assert.deepEqual(result.nodes[3].incoming, [1, 2]);
  assert.equal(result.nodes[1].fields.find((field) => field.name === "child")?.target, 2);
  assert.equal(result.nodes[1].fields.find((field) => field.name === "self")?.cycle, true);
  assert.equal(result.nodes[2].fields.find((field) => field.name === "shared")?.cycle, undefined);
});

test("known collections resolve key labels without expanding referenced objects", () => {
  const result = inspect(archive([{ $class: uid(4), "NS.keys": [uid(2)], "NS.objects": [uid(3)] }, "created", { $class: uid(5), "NS.time": 0 }, { $classname: "NSDictionary" }, { $classname: "NSDate" }]));
  assert.equal(result.nodes[1].type, "NSDictionary");
  assert.equal(result.nodes[1].contents?.[0].name, "created");
  assert.equal(result.nodes[1].contents?.[0].target, 3);
  assert.equal(result.nodes[3].summary, "2001-01-01T00:00:00.000Z");
});

test("invalid UIDs, extreme dates and imprecise numbers are diagnosed", () => {
  const result = inspect(archive([{ negative: uid(-1), fractional: uid(1.5), overflow: uid(Number.MAX_SAFE_INTEGER + 1), missing: uid(999), "NS.time": 1e300, unsafe: Infinity }]));
  assert.equal(result.nodes[1].fields.filter((field) => field.invalid).length, 6);
  assert.ok(result.issues.some((issue) => issue.includes("date")));
  assert.ok(result.issues.some((issue) => issue.includes("safe range")));
});

test("work budgets reject oversized tables and bound inline depth and cycles", () => {
  assert.throws(() => inspect(archive(Array(limits.objects).fill(0))), /10,000/);
  assert.throws(() => inspect(archive(Array.from({ length: 1000 }, () => Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`key${i}`, i]))))), /50,000/);
  let deep: unknown = 1;
  for (let i = 0; i < 100; i++) deep = { nested: deep };
  assert.ok(inspect(archive([deep])).issues.some((issue) => issue.includes("nesting")));
  const circular: Record<string, unknown> = {}; circular.self = circular;
  assert.ok(inspect(archive([circular])).issues.some((issue) => issue.includes("circular")));
});

test("unknown classes retain attributes, null references and falsy scalars", () => {
  const result = inspect(archive([{ $class: uid(2), nil: uid(0), no: false, zero: 0, empty: "" }, { $classname: "CustomThing" }]));
  assert.equal(result.nodes[1].type, "CustomThing");
  assert.equal(result.nodes[1].fields.find((field) => field.name === "nil")?.target, 0);
  assert.deepEqual(result.nodes[1].fields.filter((field) => ["no", "zero", "empty"].includes(field.name)).map((field) => field.value), ["false", "0", ""]);
});

test("behavior-bearing classes, predicates and expressions remain inert and discoverable", () => {
  const value: Archive = {
    nodes: [
      { id: 0, type: "UIClassSwapper", summary: "", incoming: [], fields: [{ name: "UIClassName", value: "#1", target: 1 }, { name: "UIOriginalClassName", value: "#2", target: 2 }] },
      { id: 1, type: "NSString", summary: "\"PaymentCardView\" (15 bytes)", incoming: [0], fields: [] },
      { id: 2, type: "NSString", summary: "UIView", incoming: [0], fields: [] },
      { id: 3, type: "NSComparisonPredicate", summary: "", incoming: [], fields: [{ name: "NS.predicateFormat", value: "#5", target: 5 }] },
      { id: 4, type: "NSFunctionExpression", summary: "", incoming: [], fields: [] },
      { id: 5, type: "NSString", summary: "\"score >= 80\" (11 bytes)", incoming: [3], fields: [] },
    ],
    roots: [], issues: [], edges: 2, cycles: 0,
  };
  assert.deepEqual(behaviors(value), [
    { id: 0, kind: "class", type: "UIClassSwapper", name: "PaymentCardView", base: "UIView" },
    { id: 3, kind: "predicate", type: "NSComparisonPredicate", source: "score >= 80" },
    { id: 4, kind: "expression", type: "NSFunctionExpression" },
  ]);
});
