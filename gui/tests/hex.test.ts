import { test } from "node:test";
import assert from "node:assert/strict";
import { PageCache, PAGE_SIZE } from "../src/lib/hex-cache.ts";
import { clampRow, interpretBytes, normalizeSelection, parseOffset } from "../src/lib/hex.ts";

test("hex ranges read across page boundaries and retry a failed page", async () => {
  let attempts = 0;
  const cache = new PageCache(PAGE_SIZE * 2 + 3, async (offset, length) => {
    if (!attempts++) throw new Error("retry");
    return Uint8Array.from({ length }, (_, i) => (offset + i) % 256).buffer;
  });
  await assert.rejects(cache.read(PAGE_SIZE - 2, 6), /retry/);
  assert.deepEqual([...await cache.read(PAGE_SIZE - 2, 6)], [254, 255, 0, 1, 2, 3]);
  assert.deepEqual([...await cache.read(PAGE_SIZE * 2, 9)], [0, 1, 2]);
});

test("hex navigation and interpretations handle reverse ranges and short buffers", () => {
  assert.deepEqual(normalizeSelection({ anchor: 10, focus: 2 }), { start: 2, end: 10, length: 9 });
  assert.equal(clampRow(999999999, 33554433, 20), 33554413);
  assert.equal(parseOffset("0x100_000"), 1048576);
  assert.equal(parseOffset("0x20junk"), null);
  const bytes = new Uint8Array([1, 2]);
  const le = interpretBytes(bytes, true), be = interpretBytes(bytes, false);
  assert.equal(le.find((v) => v.label === "Uint16")?.value, "513");
  assert.equal(be.find((v) => v.label === "Uint16")?.value, "258");
  assert.equal(le.find((v) => v.label === "Uint64")?.value, "—");
});
