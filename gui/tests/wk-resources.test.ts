import { test } from "node:test";
import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";
import { script, timings } from "../src/lib/wk-resources.ts";

test("groups resource timing entries without returning URLs or arbitrary names", () => {
  const result = runInNewContext(script, { performance: { getEntriesByType(kind) {
    assert.equal(kind, "resource");
    return [
      { initiatorType: "fetch", name: "private", duration: 10 },
      { initiatorType: "fetch", duration: 5 },
      { initiatorType: "private", duration: 0 },
    ];
  } } });
  assert.doesNotMatch(result, /private/);
  assert.deepEqual(timings(result), [
    { type: "fetch", count: 2, mean: 7.5, max: 10 },
    { type: "other", count: 1, mean: 0, max: 0 },
  ]);
});

test("handles empty buffers and rejects invalid page responses", () => {
  assert.deepEqual(timings(runInNewContext(script, { performance: { getEntriesByType: () => [] } })), []);
  for (const bad of [null, "[]", "x".repeat(3000), JSON.stringify(Array(7).fill([-1, 0, 0]))])
    assert.throws(() => timings(bad));
});
