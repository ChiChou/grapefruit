import { test } from 'node:test';
import assert from 'node:assert/strict';
import { graph } from '../src/lib/module-graph.ts';
const capture = { name: 'App', path: '/app', capturedAt: 1, partial: false, issues: [], dependencies: [{ name: 'Facade', path: '/facade', type: 'regular' }], imports: [{ name: 'call', declared: 'Facade', provider: '/implementation', address: '0x1000', type: 'function' }, { name: 'optional', declared: 'Missing', type: 'function' }] };
test('dependency graph distinguishes declarations, actual providers and unresolved imports', () => {
  const all = graph([capture], 'all');
  assert.equal(all.images.length, 4);
  assert.equal(all.images[1].path, '/facade');
  assert.equal(all.images[2].path, '/implementation');
  assert.equal(all.images[3].path, undefined);
  assert.equal(all.archive.edges, 3);
  assert.equal(graph([capture], 'declared').archive.edges, 1);
  assert.equal(graph([capture], 'resolved').archive.edges, 2);
});
