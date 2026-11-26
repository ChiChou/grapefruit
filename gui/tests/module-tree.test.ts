import { test } from 'node:test';
import assert from 'node:assert/strict';
import { children, tree } from '../src/lib/module-tree.ts';
const capture = { name: 'App', path: '/app', capturedAt: 1, partial: false, issues: [], dependencies: [{ name: 'Facade', path: '/facade', type: 'regular' }], imports: [{ name: 'call', declared: 'Facade', provider: '/implementation', address: '0x1000', type: 'function' }, { name: 'optional', declared: 'Missing', type: 'function' }] };
const id = (...path: string[]) => JSON.stringify(path);
test('declarations retain their own provider relationships and unresolved imports stay leaves', () => {
  assert.equal(children(capture, 'declared').length, 1);
  assert.equal(children(capture, 'declared')[0].imports[0].name, 'call');
  const resolved = children(capture, 'resolved');
  assert.equal(resolved[0].path, '/implementation');
  assert.equal(resolved[1].path, undefined);
  assert.equal(children(capture, 'all').length, 3);
});
test('tree preserves both parents of shared dependencies and stops ancestor cycles', () => {
  const captures = new Map([
    ['/app', { ...capture, dependencies: [...capture.dependencies, { name: 'Other', path: '/other', type: 'regular' }] }],
    ['/facade', { ...capture, path: '/facade', dependencies: [{ name: 'Shared', path: '/shared', type: 'regular' }] }],
    ['/other', { ...capture, path: '/other', dependencies: [{ name: 'Shared', path: '/shared', type: 'regular' }] }],
    ['/shared', { ...capture, path: '/shared', dependencies: [{ name: 'App', path: '/app', type: 'regular' }] }],
  ]);
  const expanded = new Set([id('/app'), id('/app', '/facade'), id('/app', '/other'), id('/app', '/facade', '/shared'), id('/app', '/other', '/shared'), id('/app', '/facade', '/shared', '/app')]);
  const rows = tree('/app', captures, expanded, 'declared');
  assert.equal(rows.filter((row) => row.path === '/shared').length, 2);
  assert.equal(rows.filter((row) => row.cycle).length, 2);
  assert.equal(rows.length, 7);
  assert.equal(new Set(rows.map((row) => row.id)).size, rows.length);
  expanded.delete(id('/app', '/facade'));
  assert.equal(tree('/app', captures, expanded, 'declared').length, 5);
  assert.equal(tree('/app', captures, new Set(), 'declared').length, 1);
});
test('combined mode merges a provider only within its parent and avoids duplicate imports', () => {
  const merged = children({ ...capture, dependencies: [{ name: 'Facade', path: '/implementation', type: 'regular' }] }, 'all');
  assert.equal(merged.length, 2);
  assert.equal(merged[0].imports.length, 1);
});
