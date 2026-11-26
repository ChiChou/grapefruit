import { test } from 'node:test';
import assert from 'node:assert/strict';
import { graph } from '../src/lib/class-graph.ts';

test('hierarchy keeps loader identities separate and hides contract edges with the contract layer', () => {
  const nodes = [
    { id: '1:Example', name: 'Example', owner: 'Loader 1', kind: 'class' as const, parent: 'base', contracts: ['protocol'] },
    { id: '2:Example', name: 'Example', owner: 'Loader 2', kind: 'class' as const, parent: 'base', contracts: [] },
    { id: 'base', name: 'Object', owner: 'boot', kind: 'class' as const, contracts: [] },
    { id: 'protocol', name: 'Runnable', owner: 'boot', kind: 'interface' as const, contracts: [] },
  ];
  const model = graph(nodes, false);
  assert.equal(model.nodes.length, 3);
  assert.deepEqual(model.nodes[2].incoming, [0, 1]);
  assert.equal(model.edges, 2);
  assert.equal(graph(nodes, true).edges, 3);
});
