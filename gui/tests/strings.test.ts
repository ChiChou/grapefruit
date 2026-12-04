import { it } from "node:test";
import assert from "node:assert/strict";
import { scan, entry, value, stride } from "../src/lib/analysis/strings.ts";
import type { Image } from "../src/lib/lief/types.ts";

const image = { info: { format: "ELF" }, sections: [] } as unknown as Image;
const rows = (data: ArrayBuffer, parsed = image) => {
  const index = scan(data, parsed);
  return Array.from({ length: index.byteLength / stride }, (_, i) => { const item = entry(index, i); return { ...item, text: value(data, item) }; });
};
it("indexes UTF-8 and unaligned UTF-16 in both byte orders without storing text", () => {
  const data = new Uint8Array(100);
  data.set(new TextEncoder().encode("hello 世界"), 0);
  data.set([119, 0, 105, 0, 100, 0, 101, 0], 31);
  data.set([0, 116, 0, 101, 0, 120, 0, 116], 60);
  const result = rows(data.buffer);
  assert.ok(result.some((s) => s.offset === 0 && s.text === "hello 世界"));
  assert.ok(result.some((s) => s.offset === 31 && s.encoding === 1 && s.text === "wide"));
  assert.ok(result.some((s) => s.offset === 60 && s.encoding === 2 && s.text === "text"));
  assert.equal(scan(data.buffer, image).byteLength, result.length * 16);
});
it("extracts short format strings, deduplicates raw matches, and respects section boundaries", () => {
  const data = new TextEncoder().encode("x\0hello\0tailOTHER").buffer;
  const parsed = { ...image, sections: [{ name: ".strtab", type: "STRTAB", offset: 0, file_size: 12 }] } as Image;
  const result = rows(data, parsed);
  assert.ok(result.some((s) => s.text === "x" && s.format));
  assert.equal(result.filter((s) => s.text === "hello").length, 1);
  assert.ok(result.some((s) => s.text === "tail" && s.format));
  assert.ok(result.some((s) => s.text === "tailOTHER" && !s.format));
});
it("rejects malformed UTF-8 and retains printable runs at EOF", () => {
  const data = new Uint8Array([0xc0, 0xaf, 0xed, 0xa0, 0x80, ...new TextEncoder().encode("last")]);
  assert.deepEqual(rows(data.buffer).map((s) => s.text), ["last"]);
});
it("recognizes Mach-O literal sections and UTF-16 format data", () => {
  const data = new Uint8Array([97, 0, 98, 0, 0, 0, 122, 0]);
  const parsed = { ...image, info: { format: "Mach-O" }, sections: [{ name: "__ustring", offset: 0, file_size: 6 }, { name: "__cstring", offset: 6, file_size: 2 }] } as Image;
  assert.ok(rows(data.buffer, parsed).some((s) => s.text === "ab" && s.format && s.encoding === 1));
  assert.ok(rows(data.buffer, parsed).some((s) => s.text === "z" && s.format));
});
