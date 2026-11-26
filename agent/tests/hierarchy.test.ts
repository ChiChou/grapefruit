import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';

let time = 0, slow = false;
const parent = { $className: 'Parent', $moduleName: '/Fixture', $superClass: null };
const child = { $className: 'Child', $moduleName: '/Fixture', $superClass: parent };
const classes = new Proxy({ Child: child, Parent: parent }, {
  ownKeys(target) { time += 2000; return Reflect.ownKeys(target); },
});
Object.assign(globalThis, { __hierarchyTest: {
  ObjC: { available: true, classes },
  copyProtocols: () => { if (slow) time += 600; return []; },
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
