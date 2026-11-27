import frida from 'frida';
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
const [deviceId, processId, name = 'AppIcon'] = process.argv.slice(2);
if (!deviceId || !processId) throw new Error('Usage: node scripts/test-assets.mjs DEVICE PID [NAME]');
const device = await frida.getDevice(deviceId);
const session = await device.attach(Number(processId));
try {
  const script = await session.createScript(await readFile(new URL('../agent/dist/test-assets.js', import.meta.url), 'utf8'));
  await script.load();
  const variants = await script.exports.probe(name);
  assert.ok(variants.length > 0);
  for (const variant of variants) {
    assert.ok(variant.width > 0 && variant.height > 0);
    assert.ok(variant.decoded, `Missing image for variant ${variant.index}`);
    assert.equal(variant.decoded.width, variant.width);
    assert.equal(variant.decoded.height, variant.height);
    assert.ok(variant.decoded.prefix.startsWith('iVBORw0KGgo'));
  }
  console.log(JSON.stringify({ name, variants }, null, 2));
} finally { await session.detach(); }
