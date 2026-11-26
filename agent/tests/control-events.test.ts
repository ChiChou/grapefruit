import { test } from "node:test";
import assert from "node:assert/strict";
import { events } from "../src/fruity/lib/control-events.ts";
test("UIControl event decoding separates registrations and preserves high bits", () => {
  assert.deepEqual(events(0), []);
  assert.deepEqual(events((1 << 6) | (1 << 13)).map((item) => item.name), ["Touch up inside", "Primary action"]);
  assert.equal(events(0x80000000)[0].mask, 2147483648);
  assert.equal(events(0xffffffff).length, 32);
});
