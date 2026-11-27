import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { detects, inspect, links, scene } from '../src/lib/nib.ts';
import { typeFor } from '../src/lib/explorer.ts';
const fixture = readFileSync(new URL('./fixtures/inspection.nib', import.meta.url));
const controlsFixture = readFileSync(new URL('./fixtures/controls.nib', import.meta.url));
test('Xcode-compiled NIB exposes views, strings and outlet references without instantiation', () => {
  assert.equal(typeFor('View.NIB'), 'nib');
  assert.equal(detects(fixture), true);
  const archive = inspect(fixture);
  assert.equal(archive.nodes.length, 27);
  assert.ok(archive.nodes.some(node => node.type === 'UILabel'));
  assert.ok(archive.nodes.some(node => node.summary.includes('NIB fixture label')));
  const outlet = archive.nodes.find(node => node.type === 'UIRuntimeOutletConnection')!;
  assert.equal(outlet.fields.filter(field => field.target !== undefined).length, 3);
  assert.ok(archive.edges > 0);
  for (const node of archive.nodes) for (const field of node.fields) if (field.target !== undefined) assert.ok(archive.nodes[field.target].incoming.includes(node.id));
  const preview = scene(archive);
  assert.equal(preview.roots.length, 1);
  assert.deepEqual(preview.roots[0].frame, { x: 0, y: 0, width: 393, height: 852 });
  assert.equal(preview.roots[0].type, 'UIView');
  assert.equal(preview.roots[0].children.length, 1);
  assert.deepEqual(preview.roots[0].children[0].frame, { x: 20, y: 80, width: 240, height: 30 });
  assert.equal(preview.roots[0].children[0].text, 'NIB fixture label');
  assert.equal(preview.roots[0].children[0].fontSize, 17);
  const sliced = Buffer.concat([Buffer.alloc(7), fixture]).subarray(7);
  assert.deepEqual(inspect(sliced), archive);
});
test('NIB rejects truncated tables, bad offsets, counts, classes and versions', () => {
  for (const length of [0, 9, 49, 100, fixture.length - 8]) assert.throws(() => inspect(fixture.subarray(0, length)));
  const mutate = (change: (bytes: Buffer) => void) => { const bytes = Buffer.from(fixture); change(bytes); assert.throws(() => inspect(bytes)); };
  mutate(bytes => bytes.writeUInt32LE(10001, 18));
  mutate(bytes => bytes.writeUInt32LE(0xffffffff, 22));
  mutate(bytes => bytes.writeUInt32LE(8, 14));
  mutate(bytes => bytes[bytes.readUInt32LE(22)] = 255);
  mutate(bytes => bytes.fill(0, bytes.readUInt32LE(22), bytes.readUInt32LE(22) + 5));
  mutate(bytes => bytes.writeUInt32LE(bytes.readUInt32LE(22), 30));
});

test('NIB primitive values preserve signed integers, precision and circular references', () => {
  const varint = (n: number) => { const out: number[] = []; do { const b = n % 128; n = Math.floor(n / 128); out.push(b | (n ? 0 : 128)); } while (n); return Buffer.from(out); };
  const data = (size: number, write: (buffer: Buffer) => void) => { const b = Buffer.alloc(size); write(b); return b; };
  const payloads = [
    Buffer.from([0, 255]),
    Buffer.concat([Buffer.from([1]), data(2, b => b.writeInt16LE(-123))]),
    Buffer.concat([Buffer.from([2]), data(4, b => b.writeInt32LE(-123456))]),
    Buffer.concat([Buffer.from([3]), data(8, b => b.writeBigInt64LE(9223372036854775807n))]),
    Buffer.from([4]), Buffer.from([5]),
    Buffer.concat([Buffer.from([6]), data(4, b => b.writeFloatLE(1.5))]),
    Buffer.concat([Buffer.from([7]), data(8, b => b.writeDoubleLE(-2.25))]),
    Buffer.concat([Buffer.from([8]), varint(130), Buffer.alloc(130, 65)]),
    Buffer.from([9]), Buffer.concat([Buffer.from([10]), Buffer.alloc(4)]),
  ];
  const sections = [
    Buffer.concat([varint(0), varint(0), varint(payloads.length)]),
    Buffer.from([129, 107]),
    Buffer.concat(payloads.map(value => Buffer.concat([varint(0), value]))),
    Buffer.concat([varint(9), varint(0), Buffer.from('NSObject\0')]),
  ];
  const header = Buffer.alloc(50); header.write('NIBArchive'); header.writeUInt32LE(1, 10); header.writeUInt32LE(9, 14);
  let offset = 50;
  sections.forEach((section, i) => { header.writeUInt32LE([1, 1, payloads.length, 1][i], 18 + 8 * i); header.writeUInt32LE(offset, 22 + 8 * i); offset += section.length; });
  const archive = inspect(Buffer.concat([header, ...sections]));
  assert.deepEqual(archive.nodes[0].fields.slice(0, 8).map(f => f.value), ['-1', '-123', '-123456', '9223372036854775807', 'true', 'false', '1.5', '-2.25']);
  assert.ok(archive.nodes[0].fields[8].value.includes('130 bytes'));
  assert.equal(archive.nodes[0].fields[9].value, 'nil');
  assert.equal(archive.cycles, 1);
  assert.equal(archive.nodes[0].fields[10].target, 0);
});

test('NIB discovers linked storyboard view archives', () => {
  const archive = {
    nodes: [
      { id: 0, type: 'UIClassSwapper', summary: '', incoming: [], fields: [{ name: 'UINibName', value: '#1', target: 1 }] },
      { id: 1, type: 'NSString', summary: 'Scene-view', incoming: [0], fields: [{ name: 'NS.bytes', value: '"Scene-view" (10 bytes)' }] },
    ],
    roots: [], edges: 1, cycles: 0, issues: [],
  };
  assert.deepEqual(links(archive), ['Scene-view.nib']);
});

test('Xcode control fixture reconstructs nested controls and stateful button content', () => {
  const preview = scene(inspect(controlsFixture));
  assert.equal(preview.count, 11);
  assert.deepEqual([preview.width, preview.height], [393, 852]);
  const root = preview.roots[0];
  const card = root.children.find(view => view.className === 'FixtureCardView')!;
  assert.equal(card.type, 'UIView');
  assert.equal(card.codeBacked, true);
  assert.equal(card.children.length, 5);
  assert.equal(card.children.find(view => view.type === 'UITextField')?.placeholder, 'Email address');
  assert.equal(card.children.find(view => view.type === 'UITextView')?.text, 'Notes can span multiple lines.');
  assert.ok(Math.abs((card.children.find(view => view.type === 'UISlider')?.value ?? 0) - 0.65) < 0.001);
  const button = root.children.find(view => view.type === 'UIButton')!;
  assert.equal(button.text, 'Continue');
  assert.equal(button.textColor?.system, 'whiteColor');
  assert.equal(root.children.find(view => view.text === 'Account setup')?.fontWeight, 2);
});
