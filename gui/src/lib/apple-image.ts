import { astc, lzfse } from "./image-codecs.ts";

export interface Pixels {
  width: number;
  height: number;
  rgba: Uint8Array<ArrayBuffer>;
  container: "AAPL" | "KTX" | "CgBI";
  compression: "ASTC 4x4" | "LZFSE and ASTC 4x4" | "Deflate";
  tiled: boolean;
}

const KTX = [0xab, 0x4b, 0x54, 0x58, 0x20, 0x31, 0x31, 0xbb, 0x0d, 0x0a, 0x1a, 0x0a];
const AAPL = [0x41, 0x41, 0x50, 0x4c, 0x0d, 0x0a, 0x1a, 0x0a];
const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const ASTC_4X4 = 0x93b0;
const BLOCK = 16;
const TILE = 32;
const MAX_PIXELS = 16_000_000;
const MAX_SOURCE = 128 * 1024 * 1024;

function starts(data: Uint8Array, magic: number[]): boolean {
  return magic.every((value, index) => data[index] === value);
}

function size(width: number, height: number): number {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width < 1 || height < 1) {
    throw new Error("Invalid image dimensions");
  }
  const pixels = width * height;
  if (!Number.isSafeInteger(pixels) || pixels > MAX_PIXELS) {
    throw new Error("Image is too large to preview");
  }
  return pixels;
}

function u32(data: Uint8Array, offset: number, little = true): number {
  if (offset < 0 || offset + 4 > data.byteLength) throw new Error("Truncated image container");
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(offset, little);
}

function text(data: Uint8Array, offset: number, length: number): string {
  if (offset < 0 || offset + length > data.byteLength) throw new Error("Truncated image container");
  return String.fromCharCode(...data.subarray(offset, offset + length));
}

function blocks(width: number, height: number): number {
  return Math.ceil(width / 4) * Math.ceil(height / 4);
}

function spread(value: number): number {
  let result = 0;
  for (let bit = 0; bit < 5; bit++) result |= ((value >> bit) & 1) << (bit * 2);
  return result;
}

const mortonX = Array.from({ length: TILE }, (_, index) => spread(index));
const mortonY = mortonX.map((value) => value << 1);

function untile(
  input: Uint8Array,
  width: number,
  height: number,
  words: number[],
  scale: number | null,
): Uint8Array {
  const widthBlocks = Math.ceil(width / 4);
  const heightBlocks = Math.ceil(height / 4);
  const exact = widthBlocks * heightBlocks;
  const tilesX = Math.ceil(widthBlocks / TILE);
  const tilesY = Math.ceil(heightBlocks / TILE);
  const padded = tilesX * tilesY * TILE * TILE;
  const word12 = words[12] ?? 0;
  if (input.byteLength === exact * BLOCK && word12 === 0) return input;
  const count = input.byteLength / BLOCK;
  if (!Number.isInteger(count) || word12 !== 1 || (count !== padded && count !== padded + 1)) {
    throw new Error("Unsupported or truncated tiled AAPL texture");
  }
  const xs = scale === 2 ? mortonY : mortonX;
  const ys = scale === 2 ? mortonX : mortonY;
  const output = new Uint8Array(exact * BLOCK);
  let outputOffset = 0;
  for (let y = 0; y < heightBlocks; y++) {
    const row = Math.floor(y / TILE) * tilesX;
    const yBits = ys[y % TILE];
    for (let x = 0; x < widthBlocks; x++) {
      const index = (row + Math.floor(x / TILE)) * TILE * TILE + (xs[x % TILE] | yBits);
      const inputOffset = index * BLOCK;
      output.set(input.subarray(inputOffset, inputOffset + BLOCK), outputOffset);
      outputOffset += BLOCK;
    }
  }
  return output;
}

async function decodeAapl(data: Uint8Array, name: string): Promise<Pixels> {
  let offset = 8;
  let words: number[] | null = null;
  let payload: Uint8Array | null = null;
  let compressed = false;
  while (offset + 8 <= data.byteLength) {
    const length = u32(data, offset);
    const kind = text(data, offset + 4, 4);
    const start = offset + 8;
    const end = start + length;
    if (end > data.byteLength) throw new Error("Truncated AAPL chunk");
    if (kind === "HEAD") {
      if (length < 44) throw new Error("Truncated AAPL header");
      words = Array.from({ length: Math.floor(length / 4) }, (_, index) => u32(data, start + index * 4));
    } else if (kind === "LZFS" || kind === "astc" || kind === "ASTC") {
      if (length < 4) throw new Error("Truncated AAPL texture chunk");
      payload = data.subarray(start + 4, end);
      compressed = kind === "LZFS";
    }
    offset = end;
  }
  if (!words || !payload) throw new Error("AAPL texture is missing required chunks");
  const format = words[4];
  const width = words[6];
  const height = words[7];
  if (format !== ASTC_4X4) throw new Error(`Unsupported AAPL texture format 0x${format.toString(16)}`);
  size(width, height);
  const exact = blocks(width, height) * BLOCK;
  const tiled = (words[12] ?? 0) === 1;
  const padded = Math.ceil(Math.ceil(width / 4) / TILE) * Math.ceil(Math.ceil(height / 4) / TILE) * TILE * TILE * BLOCK;
  const limit = tiled ? padded + BLOCK : exact;
  const raw = compressed ? await lzfse(payload, limit) : payload;
  const scale = /@2x(?:\.|$)/i.test(name) ? 2 : null;
  const linear = untile(raw, width, height, words, scale);
  const rgba = await astc(linear, width, height);
  return {
    width,
    height,
    rgba,
    container: "AAPL",
    compression: compressed ? "LZFSE and ASTC 4x4" : "ASTC 4x4",
    tiled,
  };
}

function has(data: Uint8Array, needle: string): boolean {
  const bytes = new TextEncoder().encode(needle);
  outer: for (let index = 0; index <= data.byteLength - bytes.byteLength; index++) {
    for (let offset = 0; offset < bytes.byteLength; offset++) {
      if (data[index + offset] !== bytes[offset]) continue outer;
    }
    return true;
  }
  return false;
}

async function decodeKtx(data: Uint8Array): Promise<Pixels> {
  if (data.byteLength < 64) throw new Error("Truncated KTX header");
  const little = data[12] === 1 && data[13] === 2 && data[14] === 3 && data[15] === 4;
  const big = data[12] === 4 && data[13] === 3 && data[14] === 2 && data[15] === 1;
  if (!little && !big) throw new Error("Invalid KTX byte order");
  const format = u32(data, 28, little);
  const width = u32(data, 36, little);
  const height = u32(data, 40, little);
  const keyLength = u32(data, 60, little);
  if (format !== ASTC_4X4) throw new Error(`Unsupported KTX texture format 0x${format.toString(16)}`);
  size(width, height);
  const imageOffset = 64 + keyLength;
  if (imageOffset + 4 > data.byteLength) throw new Error("Truncated KTX texture");
  const keys = data.subarray(64, imageOffset);
  const compressed = has(keys, "Compression_APPLE");
  const needed = blocks(width, height) * BLOCK;
  if (compressed && (imageOffset + 15 > data.byteLength || text(data, imageOffset + 12, 3) !== "bvx")) {
    throw new Error("Unsupported KTX compression");
  }
  const raw = compressed
    ? await lzfse(data.subarray(imageOffset + 12), Math.ceil(needed * 4 / 3) + 64)
    : data.subarray(imageOffset + 4);
  if (raw.byteLength < needed) throw new Error("Truncated KTX ASTC data");
  const rgba = await astc(raw.subarray(0, needed), width, height);
  return {
    width,
    height,
    rgba,
    container: "KTX",
    compression: compressed ? "LZFSE and ASTC 4x4" : "ASTC 4x4",
    tiled: false,
  };
}

interface Png {
  width: number;
  height: number;
  type: number;
  idat: Uint8Array;
  cgbi: boolean;
}

function png(data: Uint8Array): Png {
  let offset = 8;
  let width = 0;
  let height = 0;
  let depth = 0;
  let type = -1;
  let interlace = -1;
  let cgbi = false;
  const parts: Uint8Array[] = [];
  let total = 0;
  while (offset + 12 <= data.byteLength) {
    const length = u32(data, offset, false);
    const kind = text(data, offset + 4, 4);
    const start = offset + 8;
    const end = start + length;
    if (end + 4 > data.byteLength) throw new Error("Truncated PNG chunk");
    if (kind === "IHDR") {
      if (length !== 13) throw new Error("Invalid PNG header");
      width = u32(data, start, false);
      height = u32(data, start + 4, false);
      depth = data[start + 8];
      type = data[start + 9];
      interlace = data[start + 12];
    } else if (kind === "CgBI") {
      cgbi = true;
    } else if (kind === "IDAT") {
      parts.push(data.subarray(start, end));
      total += length;
    } else if (kind === "IEND") {
      break;
    }
    offset = end + 4;
  }
  size(width, height);
  if (!cgbi) return { width, height, type, idat: new Uint8Array(), cgbi: false };
  if (depth !== 8 || (type !== 2 && type !== 6) || interlace !== 0) {
    throw new Error("Unsupported CgBI PNG layout");
  }
  const idat = new Uint8Array(total);
  let position = 0;
  for (const part of parts) {
    idat.set(part, position);
    position += part.byteLength;
  }
  return { width, height, type, idat, cgbi: true };
}

async function inflate(input: Uint8Array, expected: number): Promise<Uint8Array> {
  const stream = new Blob([new Uint8Array(input)]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > expected) {
      await reader.cancel();
      throw new Error("CgBI data exceeds expected size");
    }
    parts.push(value);
  }
  if (length !== expected) throw new Error("Truncated CgBI pixel data");
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

function paeth(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

async function decodeCgbi(meta: Png): Promise<Pixels> {
  const channels = meta.type === 6 ? 4 : 3;
  const stride = meta.width * channels;
  const filtered = await inflate(meta.idat, (stride + 1) * meta.height);
  const pixels = new Uint8Array(stride * meta.height);
  let input = 0;
  for (let y = 0; y < meta.height; y++) {
    const filter = filtered[input++];
    const row = y * stride;
    for (let x = 0; x < stride; x++) {
      const value = filtered[input++];
      const left = x >= channels ? pixels[row + x - channels] : 0;
      const up = y ? pixels[row + x - stride] : 0;
      const upperLeft = y && x >= channels ? pixels[row + x - stride - channels] : 0;
      let delta = 0;
      if (filter === 1) delta = left;
      else if (filter === 2) delta = up;
      else if (filter === 3) delta = Math.floor((left + up) / 2);
      else if (filter === 4) delta = paeth(left, up, upperLeft);
      else if (filter !== 0) throw new Error(`Unsupported PNG filter ${filter}`);
      pixels[row + x] = (value + delta) & 0xff;
    }
  }
  const rgba = new Uint8Array(meta.width * meta.height * 4);
  for (let source = 0, target = 0; source < pixels.byteLength; source += channels, target += 4) {
    const alpha = channels === 4 ? pixels[source + 3] : 255;
    const scale = alpha && alpha < 255 ? 255 / alpha : 1;
    rgba[target] = Math.min(255, Math.round(pixels[source + 2] * scale));
    rgba[target + 1] = Math.min(255, Math.round(pixels[source + 1] * scale));
    rgba[target + 2] = Math.min(255, Math.round(pixels[source] * scale));
    rgba[target + 3] = alpha;
  }
  return {
    width: meta.width,
    height: meta.height,
    rgba,
    container: "CgBI",
    compression: "Deflate",
    tiled: false,
  };
}

export async function decode(data: Uint8Array, name: string): Promise<Pixels | null> {
  if (data.byteLength > MAX_SOURCE) throw new Error("Image is too large to preview");
  if (starts(data, AAPL)) return decodeAapl(data, name);
  if (starts(data, KTX)) return decodeKtx(data);
  if (starts(data, PNG)) {
    const meta = png(data);
    return meta.cgbi ? decodeCgbi(meta) : null;
  }
  throw new Error("Unsupported image container");
}
