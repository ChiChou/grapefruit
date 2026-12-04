import type { Analysis, Item } from "./types.ts";

interface Entry extends Item {
  offset: number;
  compressed: number;
  size: number;
  method: number;
  flags: number;
  crc: number;
}

function crc32(bytes: Uint8Array) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function archive(data: ArrayBuffer): Analysis {
  const view = new DataView(data);
  const within = (offset: number, size: number) => {
    if (offset < 0 || size < 0 || offset + size > data.byteLength) throw new Error("Truncated ZIP archive");
  };
  let end = data.byteLength - 22;
  while (end >= Math.max(0, data.byteLength - 65557)) {
    if (view.getUint32(end, true) === 0x06054b50 && end + 22 + view.getUint16(end + 20, true) === data.byteLength) break;
    end--;
  }
  if (end < Math.max(0, data.byteLength - 65557)) throw new Error("Invalid ZIP archive");
  const count = view.getUint16(end + 10, true);
  let offset = view.getUint32(end + 16, true);
  if (count === 0xffff || offset === 0xffffffff || view.getUint16(end + 4, true) !== 0) throw new Error("ZIP64 and split archives are not supported");
  const entries: Entry[] = [];
  for (let i = 0; i < count; i++) {
    within(offset, 46);
    if (view.getUint32(offset, true) !== 0x02014b50) throw new Error("Invalid ZIP directory");
    const nameSize = view.getUint16(offset + 28, true);
    const extraSize = view.getUint16(offset + 30, true);
    const commentSize = view.getUint16(offset + 32, true);
    within(offset + 46, nameSize + extraSize + commentSize);
    const name = new TextDecoder().decode(new Uint8Array(data, offset + 46, nameSize));
    entries.push({
      directory: name.endsWith("/"),
      id: String(i), name,
      offset: view.getUint32(offset + 42, true),
      compressed: view.getUint32(offset + 20, true),
      size: view.getUint32(offset + 24, true),
      method: view.getUint16(offset + 10, true),
      flags: view.getUint16(offset + 8, true),
      crc: view.getUint32(offset + 16, true),
      detail: `${view.getUint32(offset + 24, true)} B`,
    });
    offset += 46 + nameSize + extraSize + commentSize;
  }
  return {
    info: { format: "ZIP archive", files: entries.filter((entry) => !entry.directory).length, folders: entries.filter((entry) => entry.directory).length },
    lists: { contents: entries },
    disassemble: async () => "",
    extract: async (item) => {
      const entry = entries.find((entry) => entry.id === item.id);
      if (!entry) throw new Error("Missing archive entry");
      if (entry.directory) throw new Error("Select a file to open");
      if (entry.flags & 1) throw new Error("Encrypted entries are not supported");
      if (entry.size > 256 * 1024 * 1024) throw new Error("Archive entry exceeds 256 MiB");
      within(entry.offset, 30);
      if (view.getUint32(entry.offset, true) !== 0x04034b50) throw new Error("Invalid ZIP entry");
      const start = entry.offset + 30 + view.getUint16(entry.offset + 26, true) + view.getUint16(entry.offset + 28, true);
      within(start, entry.compressed);
      let output: ArrayBuffer;
      if (entry.method === 0) output = data.slice(start, start + entry.compressed);
      else if (entry.method === 8) {
        const stream = new Blob([data.slice(start, start + entry.compressed)]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
        const reader = stream.getReader();
        const parts: Uint8Array<ArrayBuffer>[] = [];
        let size = 0;
        while (true) {
          const chunk = await reader.read();
          if (chunk.done) break;
          size += chunk.value.byteLength;
          if (size > entry.size) { await reader.cancel(); throw new Error("Invalid ZIP entry size"); }
          parts.push(chunk.value);
        }
        output = await new Blob(parts).arrayBuffer();
      } else throw new Error(`Unsupported ZIP compression: ${entry.method}`);
      if (output.byteLength !== entry.size || crc32(new Uint8Array(output)) !== entry.crc) throw new Error("Damaged ZIP entry");
      return output;
    },
    dispose() {},
  };
}
