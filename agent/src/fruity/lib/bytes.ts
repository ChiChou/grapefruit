import ObjC from "frida-objc-bridge";
import { apply, type Patch } from "@/common/patch.js";

export function patch(data: ObjC.Object, size: number, patches: Patch[]) {
  const length = Number(data.length());
  if (length !== size) throw new Error("Data size changed. Reload before editing again.");
  const current = length ? new Uint8Array(data.bytes().readByteArray(length)) : new Uint8Array();
  const result = apply(current, patches);
  const buffer = Memory.alloc(result.length);
  buffer.writeByteArray(result.buffer);
  return ObjC.classes.NSData.dataWithBytes_length_(buffer, result.length);
}
