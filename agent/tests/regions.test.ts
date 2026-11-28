import { test } from "node:test";
import assert from "node:assert/strict";
import { regions } from "../src/common/memory.ts";

test("region enumeration returns bounded metadata without inspecting heap or reading pages", () => {
  let count = 2;
  Object.assign(globalThis, {
    Process: {
      enumerateRanges(spec: unknown) {
        assert.deepEqual(spec, { protection: "---", coalesce: false });
        return Array.from({ length: count }, (_, index) => ({ base: { toString: () => `0x${(4096 * index).toString(16)}`, readByteArray: () => assert.fail("Must not read pages") }, size: 4096, protection: "r--", file: { path: "/fixture", offset: index * 4096, size: 4096 } }));
      },
      enumerateMallocRanges: () => assert.fail("Must not enumerate heap allocations"),
    },
    ModuleMap: class { findName() { return "fixture"; } findPath() { return "/fixture"; } },
  });
  const value = regions();
  assert.equal(value.items.length, 2);
  assert.equal(value.items[1].modulePath, "/fixture");
  assert.equal(value.items[1].base, "0x1000");
  assert.equal(value.items[1].file?.offset, 4096);
  assert.ok(value.capturedAt >= value.startedAt);
  assert.equal(value.truncated, false);
  assert.doesNotThrow(() => JSON.stringify(value));
  count = 20001;
  const limited = regions();
  assert.equal(limited.items.length, 20000);
  assert.equal(limited.total, 20001);
  assert.equal(limited.truncated, true);
});
