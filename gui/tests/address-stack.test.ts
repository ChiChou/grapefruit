import { test } from 'node:test';
import assert from 'node:assert/strict';
import { layout, gapHeight } from '../src/lib/address-stack.ts';
const band = (id: string, start: string, size: number) => ({ id, name: id, start, size, protection: 'r-x' });
test('stack sorts 64-bit addresses and condenses gaps without inventing contiguous mappings', () => {
  const model = layout([band('b', '0xfffffff000002000', 512), band('a', '0xfffffff000000000', 4096)], 500, 1);
  assert.deepEqual(model.entries.map((entry) => entry.item?.id), ['a', undefined, 'b']);
  assert.equal(model.entries[1].end - model.entries[1].start, 4096n);
  assert.equal(model.entries[1].height, gapHeight);
  assert.equal(model.total, 4608n);
});
test('overlaps do not create false gaps and zero-byte entries remain selectable', () => {
  const model = layout([band('a', '0x1000', 8192), band('b', '0x1800', 256), band('empty', '0x2000', 0), band('c', '0x3000', 256)], 500, 1);
  assert.equal(model.entries.length, 4);
  assert.equal(model.entries[1].overlap, true);
  assert.equal(model.entries[2].height, 44);
  assert.equal(model.entries[3].overlap, false);
});
test('zoom scales block heights and bounds the virtual scroll extent', () => {
  const items = [band('a', '0x1000', 8192), band('b', '0x3000', 1024)];
  const small = layout(items, 500, 1), large = layout(items, 500, 4);
  assert.ok(large.entries[0].height > small.entries[0].height);
  assert.ok(large.entries[0].height > large.entries[1].height);
  assert.ok(layout(items, 10000, 1000000).height <= 1_000_088);
});
