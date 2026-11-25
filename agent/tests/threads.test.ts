import { test } from "node:test";
import assert from "node:assert/strict";
import * as threads from "../src/common/threads.ts";

test("thread tracing validates IDs, bounds captures, stops automatically and isolates runs", async () => {
  let summary: (value: Record<string, number>) => void = () => {};
  const followed: number[] = [], stopped: number[] = [];
  let collected = 0;
  const pointer = (value: string) => ({ toString: () => value });
  Object.assign(globalThis, {
    ptr: pointer,
    Process: { getCurrentThreadId: () => 99, enumerateThreads: () => [{ id: 7, name: "worker", state: "running", context: { pc: pointer("0x1000") } }, { id: 99, context: { pc: pointer("0x2000") } }] },
    DebugSymbol: { fromAddress: (address: { toString(): string }) => ({ name: `fn_${address}`, moduleName: "fixture" }) },
    Thread: { backtrace: () => [pointer("0x1000")] }, Backtracer: { ACCURATE: 1, FUZZY: 2 },
    Stalker: { follow: (id: number, options: { onCallSummary: typeof summary }) => { followed.push(id); summary = options.onCallSummary; }, unfollow: (id: number) => stopped.push(id), flush: () => {}, garbageCollect: () => { collected++; } },
  });
  assert.throws(() => threads.start(1), /exited/);
  assert.throws(() => threads.start(99), /agent thread/);
  assert.throws(() => threads.start(7, Infinity), /duration/);
  assert.deepEqual(threads.stack(7), [{ address: "0x1000", name: "fn_0x1000", module: "fixture" }]);
  const first = threads.start(7, 500);
  assert.throws(() => threads.start(7), /active trace/);
  summary({ "0x1000": 3, "0x2000": 7 });
  summary({ "0x1000": 4 });
  assert.equal(threads.trace()?.total, 14);
  assert.equal(threads.trace()?.calls.length, 2);
  threads.stop(first.id);
  assert.deepEqual(stopped, [7]);
  assert.equal(threads.trace()?.reason, "stopped");
  const oldSummary = summary;
  const second = threads.start(7, 500);
  oldSummary({ "0x9999": 99 });
  assert.equal(threads.trace()?.total, 0);
  assert.throws(() => threads.stop(first.id), /changed/);
  await new Promise((resolve) => setTimeout(resolve, 600));
  assert.equal(threads.trace()?.id, second.id);
  assert.equal(threads.trace()?.reason, "timeout");
  threads.start(7, 500);
  summary({ "0x1000": 2000000 });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(threads.trace()?.total, 1000000);
  assert.equal(threads.trace()?.reason, "limit");
  assert.equal(threads.trace()?.truncated, true);
  assert.equal(followed.length, 3);
  assert.ok(collected > 0);
});
