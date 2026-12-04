import { it } from "node:test";
import assert from "node:assert/strict";
import { parse } from "../src/lib/bplist.ts";
import { sample } from "../src/lib/font.ts";
const fixture = Uint8Array.from(Buffer.from("YnBsaXN0MDDVAQIDBAUGBwgMDVRibG9iVGZsYWdVaXRlbXNUbmFtZVd1bmljb2RlQ2FiYwmjCQoLEAET//////////sTEAAAAAAAAABfEA9BcmNoaXZlIHByZXZpZXdiW1dPUwgTGB0jKDA0NTk7RE1fAAAAAAAAAQEAAAAAAAAADgAAAAAAAAAAAAAAAAAAAGQ=", "base64")).buffer;
it("decodes binary plist values without losing large integers", () => {
 const value = parse(fixture) as Record<string, unknown>;
 assert.equal(value.name, "Archive preview"); assert.equal(value.unicode, "字体"); assert.equal(value.flag, true);
 assert.deepEqual(value.items, [1, -5, { $integer: "1152921504606846976" }]);
 assert.deepEqual(value.blob, { $data: "YWJj" });
});
it("rejects malformed binary plist tables", () => {
 assert.throws(() => parse(fixture.slice(0, 20)));
 const bad = fixture.slice(0); new DataView(bad).setBigUint64(bad.byteLength - 8, 0xffffffffffffffffn);
 assert.throws(() => parse(bad));
});
it("chooses only supported sample glyphs from a font cmap", () => {
 const data = new ArrayBuffer(80), view = new DataView(data);
 view.setUint16(4, 1); view.setUint32(12, 0x636d6170); view.setUint32(20, 28);
 view.setUint16(30, 1); view.setUint16(32, 3); view.setUint32(36, 12);
 view.setUint16(40, 12); view.setUint32(52, 1); view.setUint32(56, 0x4e00); view.setUint32(60, 0x4e02); view.setUint32(64, 1);
 assert.equal(sample(data), "一 丁 丂 ");
 assert.match(sample(new ArrayBuffer(0)), /quick brown fox/);
});
