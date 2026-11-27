import ObjC from 'frida-objc-bridge';
import * as catalog from '../../src/fruity/modules/assetcatalog.js';

rpc.exports = {
  probe(name: string) {
    const pool = ObjC.classes.NSAutoreleasePool.alloc().init();
    try {
      const variants = catalog.variants('default', name);
      return variants.map(variant => {
        const image = catalog.image('default', name, variant.index);
        return { ...variant, decoded: image && { width: image.width, height: image.height, prefix: image.png.slice(0, 12), bytes: image.png.length } };
      });
    } finally { pool.release(); }
  },
};
