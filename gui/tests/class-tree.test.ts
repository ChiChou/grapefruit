import { test } from 'node:test';
import assert from 'node:assert/strict';
import { index, rows } from '../src/lib/class-tree.ts';
test('filter keeps ancestors and excludes unrelated siblings', () => {
  const tree = { names: ['Root', 'Parent', 'Child', 'Sibling'], parents: [-1, 0, 1, 0] };
  assert.deepEqual(rows(tree, index(tree), new Set(), 'child'), { rows: [{ id: 0, depth: 0 }, { id: 1, depth: 1 }, { id: 2, depth: 2 }], matches: 1 });
  assert.equal(rows(tree, index(tree), new Set(), '').rows.length, 1);
  assert.equal(rows(tree, index(tree), new Set([0]), '').rows.length, 3);
});
test('deep class tree traversal does not recurse', () => {
  const tree = { names: Array.from({ length: 50000 }, (_, i) => `Class${i}`), parents: Array.from({ length: 50000 }, (_, i) => i - 1) };
  const result = rows(tree, index(tree), new Set(), 'Class49999');
  assert.equal(result.rows.length, 50000);
  assert.equal(result.matches, 1);
});
