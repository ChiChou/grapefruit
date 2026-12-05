import { properties } from "../../../../agent/src/common/checksec/properties.ts";
import type { Image } from "../lief/types.ts";
import type { Facts } from "../../../../agent/src/common/checksec/types.ts";
export function facts(image: Image): Facts {
  const macho = image.info.format === "Mach-O";
  const errors: string[] = [];
  let props: Facts["properties"];
  try { if (image.notes) props = Object.assign({}, ...image.notes.map((note) => properties(Uint8Array.from(note.description), image.info.arch, image.info.class === "ELF64", image.info.endian !== "MSB"))); }
  catch (error) { errors.push(String(error)); }
  return { properties: props, errors,
    format: image.info.format, source: "file", arch: image.info.arch,
    fileType: image.info.file_type ?? "Unknown", flags: image.info.flags, subtype: image.info.cpu_subtype,
    imports: image.imports, exports: image.exports, symbols: image.symbols,
    sections: image.sections.map((s) => s.name), segments: image.segments,
    stripped: macho ? image.symbols.some((s) => s.raw_type === undefined) ? undefined : !image.symbols.some((s) => s.raw_type !== undefined && ((s.raw_type & 0xe0) !== 0 || (s.raw_type & 0x0e) !== 0 && !(s.raw_type & 1))) : !image.sections.some((s) => s.type === "SYMTAB"),
    dynamic: image.dynamic,
    commands: image.commands?.map((c) => ({ type: c.type, path: typeof c.fields?.path === "string" ? c.fields.path : undefined, cryptId: typeof c.fields?.crypt_id === "number" ? c.fields.crypt_id : undefined })),
  };
}
