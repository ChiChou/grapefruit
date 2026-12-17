import { open } from "node:fs/promises";

const maxBytes = 8 * 1024 * 1024;
const decoder = new TextDecoder("utf8", { fatal: true, ignoreBOM: true });

export async function inspect(file: string, grpc: boolean) {
  const handle = await open(file, "r");
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maxBytes) throw new Error("Expected a regular file up to 8 MiB");
    const bytes = Buffer.alloc(stat.size);
    for (let offset = 0; offset < bytes.length;) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset);
      if (!bytesRead) throw new Error("File changed during read");
      offset += bytesRead;
    }
    return decode(bytes, grpc);
  } finally {
    await handle.close();
  }
}

export function decode(bytes: Buffer, grpc = false) {
  let pos = 0;
  let end = bytes.length;
  let remaining = 10000;

  function fail(reason: string): never {
    throw new Error(`${reason} at byte ${pos}`);
  }

  function take(size: number) {
    if (size > end - pos) fail("Truncated message");
    const start = pos;
    pos += size;
    return bytes.subarray(start, pos);
  }

  function varint() {
    let n = 0n;
    for (let shift = 0n; shift < 64n; shift += 7n) {
      if (pos === end) fail("Truncated varint");
      const b = bytes[pos++];
      if (shift === 63n && b > 1) fail("Varint overflow");
      n |= BigInt(b & 127) << shift;
      if (b < 128) return n;
    }
    return fail("Varint overflow");
  }

  function field() {
    const offset = pos;
    const tag = varint();
    const number = Number(tag >> 3n);
    if (!number || number > 0x1fffffff) fail("Invalid field number");
    const wire = Number(tag & 7n);
    const base = { offset, number, wire };
    switch (wire) {
      case 0: return { ...base, unsigned: String(varint()) };
      case 1: return { ...base, unsigned: String(take(8).readBigUInt64LE()) };
      case 5: return { ...base, unsigned: String(take(4).readUInt32LE()) };
      case 2: {
        const length = varint();
        if (length > BigInt(end - pos)) fail("Truncated bytes field");
        const data = take(Number(length));
        const preview = data.subarray(0, 128);
        let utf8: string | undefined;
        try { utf8 = decoder.decode(preview); } catch { /* Binary preview. */ }
        return { ...base, length: data.length, hex: preview.toString("hex"), utf8, truncated: preview.length < data.length };
      }
      default: return fail(`Unsupported wire type ${wire}`);
    }
  }

  function message() {
    const offset = pos;
    const fields = [];
    while (pos < end) {
      if (--remaining < 0) fail("Exceeded 10000 fields");
      fields.push(field());
    }
    return { offset, length: end - offset, fields };
  }

  if (!grpc) return { messages: [message()] };
  const messages = [];
  while (pos < bytes.length) {
    if (messages.length >= 1000) fail("Exceeded 1000 frames");
    end = bytes.length;
    const header = take(5);
    if (header[0] !== 0) fail("Expected uncompressed gRPC frame");
    const size = header.readUInt32BE(1);
    if (size > end - pos) fail("Truncated gRPC frame");
    end = pos + size;
    messages.push(message());
  }
  return { messages };
}
