import { test } from "node:test";
import assert from "node:assert/strict";
import { events, extent, intersects } from "../src/lib/timeline.ts";

test("request intervals and hook instants preserve clock provenance and unknown durations", () => {
  const result = events([
    { id: "done", startTime: 1000, endTime: 1300, method: "GET", url: "/a" },
    { id: "pending", startTime: 1200 },
    { id: "invalid", startTime: Infinity },
    { id: "reversed", startTime: 1400, endTime: 1300, error: "failed" },
  ], [{ id: 1, timestamp: new Date(1200).toISOString(), symbol: "open", direction: "enter" }, { id: 2, timestamp: "bad" }], 100);
  assert.equal(result.invalid, 2);
  const done = result.items.find((item) => item.id === "request:done")!;
  assert.deepEqual([done.start, done.end], [1100, 1400]);
  assert.equal(result.items.find((item) => item.id === "hook:1")?.start, 1200);
  const pending = result.items.find((item) => item.id === "request:pending")!;
  assert.equal(pending.start, pending.end);
  assert.equal(pending.incomplete, true);
  assert.equal(result.items.find((item) => item.id === "request:reversed")?.incomplete, true);
  assert.deepEqual(extent(result.items), [1100, 1500]);
  assert.equal(intersects(done, 1200, 1250), true);
  assert.equal(intersects(done, 1401, 1500), false);
  assert.deepEqual(extent([]), [0, 1]);
});
