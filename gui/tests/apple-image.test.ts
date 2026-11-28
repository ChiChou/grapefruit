import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { before, test } from "node:test";
import { deflateRawSync } from "node:zlib";

const le = (value: number) => Buffer.from([
  value & 0xff,
  (value >>> 8) & 0xff,
  (value >>> 16) & 0xff,
  value >>> 24,
]);
const be = (value: number) => Buffer.from([
  value >>> 24,
  (value >>> 16) & 0xff,
  (value >>> 8) & 0xff,
  value & 0xff,
]);
const chunk = (name: string, data: Uint8Array, length = be) => Buffer.concat([
  length(data.byteLength),
  Buffer.from(name),
  data,
  name === "HEAD" || name === "astc" ? Buffer.alloc(0) : Buffer.alloc(4),
]);

before(async () => {
  const wasm = await readFile(new URL("../public/image-codecs/codecs.wasm", import.meta.url));
  globalThis.fetch = async () => new Response(wasm);
});

test("decodes an uncompressed AAPL ASTC texture to RGBA", async () => {
  const words = [0, 0, 0, 0, 0x93b0, 0, 4, 4, 0, 0, 1, 0, 0];
  const head = Buffer.concat(words.map(le));
  const block = Buffer.from([
    0xfc, 0x0d, 0, 0, 0, 0, 0, 0,
    0, 10, 0, 20, 0, 30, 0, 255,
  ]);
  const file = Buffer.concat([
    Buffer.from([0x41, 0x41, 0x50, 0x4c, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("HEAD", head, le),
    chunk("astc", Buffer.concat([le(block.byteLength), block]), le),
  ]);
  const { decode } = await import("../src/lib/apple-image.ts");
  const result = await decode(file, "sample.ktx");
  assert.ok(result);
  assert.deepEqual(
    { width: result.width, height: result.height, container: result.container },
    { width: 4, height: 4, container: "AAPL" },
  );
  assert.equal(result.rgba.byteLength, 64);
  assert.deepEqual([...result.rgba.subarray(0, 4)], [10, 20, 30, 255]);
});

test("normalizes CgBI premultiplied BGRA pixels", async () => {
  const header = Buffer.concat([be(2), be(1), Buffer.from([8, 6, 0, 0, 0])]);
  const row = Buffer.from([0, 25, 50, 100, 128, 30, 20, 10, 255]);
  const file = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("CgBI", Buffer.alloc(0)),
    chunk("IHDR", header),
    chunk("IDAT", deflateRawSync(row)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
  const { decode } = await import("../src/lib/apple-image.ts");
  const result = await decode(file, "sample.png");
  assert.ok(result);
  assert.deepEqual([...result.rgba], [199, 100, 50, 128, 10, 20, 30, 255]);
});
