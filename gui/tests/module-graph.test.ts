import { test } from 'node:test';
import assert from 'node:assert/strict';
import { graph } from '../src/lib/module-graph.ts';
const capture = (path: string, paths: string[]) => ({ path, name: path, capturedAt: 1, partial: false, issues: [], imports: [], dependencies: paths.map(path => ({ name: path, path, type: 'regular' })) });
test('dependency graph deduplicates shared modules and retains cycle edges', () => {
  const captures = new Map([
    ['/app', capture('/app', ['/a', '/b'])], ['/a', capture('/a', ['/shared'])],
    ['/b', capture('/b', ['/shared'])], ['/shared', capture('/shared', ['/app'])],
  ]);
  const result = graph('/app', captures, 'declared');
  assert.equal(result.items.length, 4);
  assert.equal(result.archive.edges, 5);
  assert.equal(result.archive.cycles, 1);
  const shared = result.items.findIndex(item => item.path === '/shared');
  assert.equal(result.archive.nodes[shared].incoming.length, 2);
});
test('uncaptured dependencies are leaves and graph expansion is bounded', () => {
  const captures = new Map([['/app', capture('/app', Array.from({ length: 501 }, (_, i) => '/' + i))]]);
  const result = graph('/app', captures, 'declared');
  assert.equal(result.items.length, 400);
  assert.equal(result.archive.edges, 399);
  assert.equal(result.omitted, 102);
  assert.equal(result.archive.nodes[1].summary, 'Not inspected');
});
