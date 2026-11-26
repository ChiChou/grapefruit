import { test } from "node:test";
import assert from "node:assert/strict";
import { layout, hit, windowAt, fraction } from "../src/lib/regions.ts";

test("packed region map preserves 64-bit address order and exact boundary selection", () => {
  const result = layout([
    { base: "0xfffffff000002000", size: 4096, protection: "r--" },
    { base: "0xfffffff000001000", size: 4096, protection: "rw-" },
  ]);
  assert.equal(result.total, 8192n);
  assert.equal(hit(result.items, 0n)?.region.base, "0xfffffff000001000");
  assert.equal(hit(result.items, 4095n)?.region.base, "0xfffffff000001000");
  assert.equal(hit(result.items, 4096n)?.region.base, "0xfffffff000002000");
  assert.equal(hit(result.items, 8192n), undefined);
  assert.equal(hit(result.items, -1n), undefined);
  assert.equal(fraction(4096n, result.total), 0.5);
});

test("map zoom and pan clamp to the available data, including empty and tiny maps", () => {
  assert.deepEqual(windowAt(-100n, 10n, 100n), { start: 0n, end: 10n });
  assert.deepEqual(windowAt(99n, 10n, 100n), { start: 90n, end: 100n });
  assert.deepEqual(windowAt(50n, 200n, 100n), { start: 0n, end: 100n });
  assert.deepEqual(windowAt(0n, 0n, 1n), { start: 0n, end: 1n });
  assert.deepEqual(layout([]), { items: [], total: 0n });
});
