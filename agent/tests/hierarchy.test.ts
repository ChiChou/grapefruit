import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';

let time = 0, slow = false, enumerations = 0, protocolReads = 0;
const parent = { $className: 'Parent', $moduleName: '/Fixture', $superClass: null };
const child = { $className: 'Child', $moduleName: '/Fixture', $superClass: parent };
const classes = new Proxy({ Child: child, Parent: parent }, {
  ownKeys(target) { enumerations++; time += 2000; return Reflect.ownKeys(target); },
});
Object.assign(globalThis, { __hierarchyTest: {
  ObjC: { available: true, classes },
  copyProtocols: () => { protocolReads++; if (slow) time += 600; return []; },
  resolveMethod: () => { throw new Error('Not used by capture'); },
  Date: { now: () => time },
} });
const source = readFileSync(new URL('../src/fruity/modules/hierarchy.ts', import.meta.url), 'utf8').replace(/^import .*;\n/gm, '');
const module = await import(`data:text/javascript;base64,${Buffer.from('const { ObjC, copyProtocols, resolveMethod, Date } = globalThis.__hierarchyTest;\n' + stripTypeScriptTypes(source)).toString('base64')}`);

test('slow native enumeration does not consume the class metadata traversal budget', () => {
  const result = module.capture('Child');
  assert.deepEqual(result.matches, ['Child']);
  assert.equal(result.nodes.find((n: any) => n.id === 'Child').parent, 'Parent');
  assert.equal(result.partial, false);
});

test('slow metadata traversal still reports partial results', () => {
  slow = true;
  try { assert.equal(module.capture().partial, true); }
  finally { slow = false; }
});

test('exact inspection reads one ancestor reference without enumerating classes or protocols', () => {
  enumerations = 0; protocolReads = 0;
  const child = module.inspect('Child');
  assert.equal(child.node.parent, 'Parent');
  assert.equal(child.node.name, 'Child');
  assert.equal(enumerations, 0);
  assert.equal(protocolReads, 0);
  assert.deepEqual(child.node.contracts, []);
  assert.equal(module.inspect('Parent').node.parent, undefined);
  module.inspect('Child', true);
  assert.equal(protocolReads, 1);
  assert.equal(enumerations, 0);
});

test('exact inspection rejects missing or invalid class names without scanning', () => {
  enumerations = 0;
  assert.throws(() => module.inspect('Missing'), /Class not found/);
  assert.throws(() => module.inspect(''), /exact class name/);
  assert.throws(() => module.inspect('x'.repeat(1025)), /exact class name/);
  assert.equal(enumerations, 0);
});
