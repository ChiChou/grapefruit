export interface Patch { offset: number; before: number[]; after: number[] }

export const limit = 1024 * 1024;

export function validate(size: number, patches: Patch[]) {
  if (!Number.isSafeInteger(size) || size < 0 || !Array.isArray(patches) || !patches.length || patches.length > limit)
    throw new Error("Invalid byte patches");
  let end = 0;
  let count = 0;
  for (const patch of patches) {
    if (!patch || !Number.isSafeInteger(patch.offset) || patch.offset < end ||
      !Array.isArray(patch.before) || !Array.isArray(patch.after) || !patch.before.length ||
      patch.before.length !== patch.after.length || patch.offset + patch.after.length > size ||
      [...patch.before, ...patch.after].some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255))
      throw new Error("Invalid byte patch range");
    count += patch.after.length;
    if (count > limit) throw new Error("Byte patches exceed 1 MiB");
    end = patch.offset + patch.after.length;
  }
}

export function apply(bytes: Uint8Array, patches: Patch[]) {
  validate(bytes.length, patches);
  for (const patch of patches) {
    if (patch.before.some((byte, index) => bytes[patch.offset + index] !== byte))
      throw new Error("Bytes changed since they were read. Reload before editing again.");
  }
  const result = bytes.slice();
  for (const patch of patches) result.set(patch.after, patch.offset);
  return result;
}
