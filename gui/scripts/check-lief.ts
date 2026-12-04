import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { inspect } from "../src/lib/lief/runtime.ts";
import { elf, macho } from "./fixtures/native.ts";

const module = await WebAssembly.compile(await readFile(new URL("../public/lief/lief.wasm", import.meta.url)));
const code = new Uint8Array([0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
for (const [format, bytes] of [["ELF", elf(183, code, true)], ["Mach-O", macho(code)]] as const) {
  const image = await inspect(module, new Uint8Array(bytes));
  assert.equal(image.info.format, format);
  assert.match(image.info.arch, /ARM64|AARCH64/);
  const section = image.sections.find((s) => s.name === (format === "ELF" ? ".text" : "__text"));
  assert(section);
  assert.equal(section.offset, 0x1000);
  assert.equal(section.file_size, code.length);
  assert.equal(section.permissions, "r-x");
  assert.deepEqual(new Uint8Array(bytes, section.offset, section.file_size), code);
  console.log(`${format}: address ${section.address}, file offset ${section.offset}, permissions ${section.permissions}`);
}
await assert.rejects(inspect(module, new Uint8Array([1, 2, 3])), /parse executable|Unsupported/);
for (const path of process.argv.slice(2)) {
  const image = await inspect(module, await readFile(path));
  assert(image.sections.length > 0);
  console.log(`${path}: ${image.info.format}, ${image.functions.length} functions, ${image.imports.length} imports`);
}
