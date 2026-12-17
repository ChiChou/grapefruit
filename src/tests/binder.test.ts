import assert from "node:assert/strict";
import { test } from "node:test";
import { summarize } from "../lib/binder.ts";

const header = "Per-UID raw data (top 90% by cpu time) (package/uid, call_desc, call_count, recorded_call_count, exception_count, cpu_time_micros, max_latency_time_micros):";

test("merges Binder calls across UIDs and reports sample coverage", async () => {
  const result = await summarize(["Sampling interval period: 1000", header,
    "app/1,Example#read,100,2,1,25,30", "app/2,Example#read,10,1,0,50,12",
    "app/2,Example#write,1,1,0,65,41", "bad", "Per-UID Summary (cpu_time):", "other"], 1);
  assert.deepEqual(result, { interval: 1000, coverage: "Per-UID raw data (top 90% by cpu time)", rows: 3, skipped: 1,
    truncated: true, operations: [{ call: "Example#read", calls: 110, recorded: 3, exceptions: 1, cpuMicros: 75, maxLatencyMicros: 30 }] });
});

test("distinguishes no samples from unsupported dumps", async () => {
  assert.deepEqual((await summarize([header, ""], 10)).operations, []);
  await assert.rejects(summarize(["Permission denied"], 1), /Expected/);
  await assert.rejects(summarize(["Per-UID raw data (foo):"], 1), /column/);
});
