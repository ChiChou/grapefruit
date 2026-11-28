import { validate, type Patch } from "@/common/patch.js";
import * as posix from "@/lib/posix.js";

export function size(path: string): number {
  const fd = posix.open(path, posix.O_RDONLY, 0);
  if (fd < 0) return 0;
  const n = posix.lseek(fd, 0, posix.SEEK_END);
  posix.close(fd);
  return n;
}

export function readFile(path: string, limit?: number): ArrayBuffer | null {
  if (limit !== undefined && limit <= 0) return new ArrayBuffer(0);

  const fd = posix.open(path, posix.O_RDONLY, 0);
  if (fd < 0) return null;

  const total = posix.lseek(fd, 0, posix.SEEK_END);
  const toRead = limit ? Math.min(total, limit) : total;
  if (toRead <= 0) {
    posix.close(fd);
    return new ArrayBuffer(0);
  }

  posix.lseek(fd, 0, posix.SEEK_SET);
  const buf = Memory.alloc(toRead);
  let got = 0;
  while (got < toRead) {
    const n = posix.read(fd, buf.add(got), toRead - got);
    if (n <= 0) break;
    got += n;
  }

  posix.close(fd);
  return buf.readByteArray(got);
}

export function readRange(
  path: string,
  offset: number,
  length: number,
): ArrayBuffer | null {
  const fd = posix.open(path, posix.O_RDONLY, 0);
  if (fd < 0) return null;

  posix.lseek(fd, offset, posix.SEEK_SET);
  const buf = Memory.alloc(length);
  let got = 0;
  while (got < length) {
    const n = posix.read(fd, buf.add(got), length - got);
    if (n <= 0) break;
    got += n;
  }

  posix.close(fd);
  if (got === 0) return new ArrayBuffer(0);
  return buf.readByteArray(got);
}

export function rename(src: string, dst: string): boolean {
  const result = posix.rename(src, dst);
  if (result !== 0) throw new Error(`rename failed: ${src} -> ${dst}`);
  return true;
}

export function unlink(path: string): void {
  posix.unlink(path);
}

export function isWritable(path: string): boolean {
  return posix.access(path, posix.W_OK) === 0;
}

export function isReadable(path: string): boolean {
  return posix.access(path, posix.R_OK) === 0;
}

export function isExecutable(path: string): boolean {
  return posix.access(path, posix.X_OK) === 0;
}

export function patch(path: string, expectedSize: number, patches: Patch[]) {
  validate(expectedSize, patches);
  const fd = posix.open(path, posix.O_RDWR, 0);
  if (fd < 0) throw new Error("Cannot open file for writing");
  const written: Patch[] = [];
  function transfer(offset: number, bytes: number[], write: boolean) {
    if (posix.lseek(fd, offset, posix.SEEK_SET) !== offset) throw new Error("Cannot seek to byte range");
    const buffer = Memory.alloc(bytes.length);
    if (write) buffer.writeByteArray(bytes);
    let done = 0;
    while (done < bytes.length) {
      const count = (write ? posix.write : posix.read)(fd, buffer.add(done), bytes.length - done);
      if (count <= 0) throw new Error(write ? "Incomplete byte write" : "Incomplete byte read");
      done += count;
    }
    if (!write) {
      const current = new Uint8Array(buffer.readByteArray(bytes.length)!);
      if (bytes.some((byte, index) => current[index] !== byte)) throw new Error("File bytes changed. Reload before editing again.");
    }
  }
  try {
    if (posix.lseek(fd, 0, posix.SEEK_END) !== expectedSize) throw new Error("File size changed. Reload before editing again.");
    for (const item of patches) transfer(item.offset, item.before, false);
    for (const item of patches) {
      transfer(item.offset, item.before, false);
      written.push(item);
      transfer(item.offset, item.after, true);
    }
  } catch (error) {
    try { for (const item of written.reverse()) transfer(item.offset, item.before, true); }
    catch { throw new Error(`Byte write failed and rollback was incomplete. Reload the file to inspect its contents. ${error}`); }
    throw error;
  } finally { posix.close(fd); }
}
