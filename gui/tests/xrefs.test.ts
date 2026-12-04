import { it } from "node:test";
import assert from "node:assert/strict";
import "fake-indexeddb/auto";
import { pack, lookup, cache, save, cached } from "../src/lib/disasm/index-cache.ts";

it("stores compact sorted references, deduplicates and binary-searches targets", async () => {
  const data = pack([[0x2000, 0x1008, 1], [0x100000000, 0x1004, 0], [0x2000, 0x1000, 2], [0x2000, 0x1008, 1]]);
  assert.equal(data.byteLength, 8 + 3 * 20);
  assert.deepEqual(lookup(data, 0x2000), [{ from: 0x1000, kind: "jump" }, { from: 0x1008, kind: "call" }]);
  assert.deepEqual(lookup(data, 0x100000000), [{ from: 0x1004, kind: "data" }]);
  assert.deepEqual(lookup(data, 42), []);
  const db = await cache();
  await save(db, "hash-a", data);
  assert.deepEqual(await cached(db, "hash-a"), data);
  assert.equal(await cached(db, "hash-b"), undefined);
  for (let i = 0; i < 17; i++) await save(db, `hash-${i}`, pack([]));
  assert.equal(await cached(db, "hash-a"), undefined);
  db.close();
});
