import frida from 'frida';
import { readFile } from 'node:fs/promises';
const [deviceId, processId] = process.argv.slice(2);
if (!deviceId || !processId) throw new Error('Usage: node scripts/probe-assets.mjs DEVICE PID');
const device = await frida.getDevice(deviceId);
console.error("Attaching to", processId);
const session = await device.attach(Number(processId));
console.error("Attached");
try {
  const code = await readFile(new URL('../agent/dist/bridges/objc.js', import.meta.url), 'utf8');
  const script = await session.createScript(code + `
  rpc.exports = { probe() {
    const pool = bridge.classes.NSAutoreleasePool.alloc().init();
    try {
      const bundle = bridge.classes.NSBundle.mainBundle();
      const catalog = bridge.classes.CUICatalog.defaultUICatalogForBundle_(bundle);
      const names = catalog.allImageNames();
      const icons = [];
      for (let i = 0; i < names.count(); i++) {
        const name = names.objectAtIndex_(i).toString();
        if (!/appicon/i.test(name)) continue;
        const entry = { name };
        try { const images = catalog.imagesWithName_(name); entry.count = images ? Number(images.count()) : 0; entry.items = []; if(images) for(let j=0;j<images.count();j++) { const item=images.objectAtIndex_(j); entry.items.push({type:item.$className,scale:typeof item.scale === "function" ? Number(item.scale()) : null,description:item.debugDescription().toString()}); } entry.collection = images?.$className; entry.collectionMethods = images?.$methods.filter(m => /objectAt|allObjects|allValues|firstObject/.test(m)); const list = images && typeof images.allObjects === "function" ? images.allObjects() : images; if (list && typeof list.objectAtIndex_ === "function" && list.count()) { const first = list.objectAtIndex_(0); entry.first = { type: first.$className, methods: first.$ownMethods, rendition: typeof first._rendition === "function" ? { type: first._rendition().$className, methods: first._rendition().$methods.filter(m => /size|scale|image/i.test(m)) } : null }; } } catch (e) { entry.error = String(e); }
        entry.scales = [];
        for (const scale of [1, 2, 3]) {
          try { const image = catalog.imageWithName_scaleFactor_(name, scale); entry.scales.push(image ? { scale, type: image.$className, actualScale: Number(image.scale()), methods: image.$methods.filter(m => /image|rendition/i.test(m)) } : { scale, empty: true }); }
          catch(e) { entry.scales.push({ scale, error: String(e) }); }
        }
        icons.push(entry);
      }
      return { bundle: bundle.bundleIdentifier().toString(), icons, methods: catalog.$methods.filter(m => /image|icon|rendition/i.test(m)) };
    } finally { pool.release(); }
  } };`);
  await script.load();
  console.error("Reading catalog");
  console.log(JSON.stringify(await script.exports.probe(), null, 2));
} finally { await session.detach(); }
