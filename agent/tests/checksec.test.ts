import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { test } from "node:test";

const url = (code: string) => `data:text/javascript;base64,${Buffer.from(code).toString("base64")}`;
class Int {
  value: number;
  constructor(value: number) { this.value = value; }
  add(n: number) { return new Int(this.value + n); }
  compare(n: number) { return Math.sign(this.value - n); }
  toNumber() { return this.value; }
}
let memory: Buffer;
class Ptr {
  value: number;
  constructor(value: number) { this.value = value; }
  add(n: number | Int) { return new Ptr(this.value + (n instanceof Int ? n.value : n)); }
  sub(n: Int) { return new Ptr(this.value - n.value); }
  readU8() { return memory.readUInt8(this.value); }
  readU16() { return memory.readUInt16LE(this.value); }
  readU32() { return memory.readUInt32LE(this.value); }
  readU64() { return new Int(Number(memory.readBigUInt64LE(this.value))); }
  readS64() { return new Int(Number(memory.readBigInt64LE(this.value))); }
}
const offsets = { e_type: 16, e_machine: 18, e_phoff: 32, e_phentsize: 54, e_phnum: 56, p_type: 0, p_flags: 4, p_offset: 8, p_vaddr: 16, p_filesz: 32, p_memsz: 40, d_tag: 0, d_val: 8 };
const context = globalThis as any;
context.__elf = { C: (name: string) => name === "sizeof_Elf64_Dyn" ? 16 : offsets[name.replace(/^off_Elf64_\w+?_/, "") as keyof typeof offsets], uint64: (n: number) => new Int(n) };
let source = readFileSync(new URL("../src/droid/parser/elf.ts", import.meta.url), "utf8");
source = source.replace(/const cm = new CModule\(`[\s\S]*?\n}\n/, 'const { C, uint64 } = globalThis.__elf;\n');
const parser = url(stripTypeScriptTypes(source));
const { parseELF } = await import(parser);
source = readFileSync(new URL("../src/droid/modules/checksec/elf.ts", import.meta.url), "utf8");
const checker = url(stripTypeScriptTypes(source).replace('"../../parser/elf.js"', JSON.stringify(parser)));
const { default: checksec } = await import(checker);
source = readFileSync(new URL("../src/droid/modules/checksec/index.ts", import.meta.url), "utf8");
const { all } = await import(url(stripTypeScriptTypes(source).replace('"./elf.js"', JSON.stringify(checker))));

function fixture() {
  memory = Buffer.alloc(0x6000);
  memory.writeUInt32LE(0x464c457f, 0);
  memory[4] = 2; memory[5] = 1;
  memory.writeUInt16LE(3, 16); memory.writeUInt16LE(183, 18);
  memory.writeBigUInt64LE(64n, 32);
  memory.writeUInt16LE(56, 54); memory.writeUInt16LE(4, 56);
  function ph(index: number, type: number, offset: number, addr: number, size: number) {
    const p = 64 + index * 56;
    memory.writeUInt32LE(type, p);
    memory.writeBigUInt64LE(BigInt(offset), p + 8);
    memory.writeBigUInt64LE(BigInt(addr), p + 16);
    memory.writeBigUInt64LE(BigInt(size), p + 32);
    memory.writeBigUInt64LE(BigInt(size), p + 40);
  }
  ph(0, 1, 0, 0x1000, 0x6000);
  ph(1, 2, 0x500, 0x3000, 32);
  ph(2, 4, 0x600, 0x4000, 32);
  ph(3, 0x6474e552, 0, 0, 0);
  memory.writeBigUInt64LE(24n, 0x2000);
  memory.writeUInt32LE(4, 0x3000);
  memory.writeUInt32LE(16, 0x3004);
  memory.writeUInt32LE(5, 0x3008);
  memory.write("GNU\0", 0x300c);
  memory.writeUInt32LE(0xc0000000, 0x3010);
  memory.writeUInt32LE(4, 0x3014);
  memory.writeUInt32LE(3, 0x3018);
  return { name: "libchrome.so", path: "/data/app/chrome/libchrome.so", base: new Ptr(0), enumerateSections: () => [], enumerateSymbols: () => [], enumerateExports: () => [], enumerateImports: () => [] };
}
test("ELF uses load bias and virtual addresses for dynamic and GNU notes", () => {
  const mod = fixture();
  assert.deepEqual(parseELF(mod).dyn, [{ tag: 24, val: 0 }]);
  const result = checksec(mod);
  assert.equal(result.relro, "full");
  assert.deepEqual(result.cfi, { clang: "none", bti: true, pac: true });
});
test("malformed note sizes terminate with an error", () => {
  const mod = fixture();
  memory.writeUInt32LE(0xffffffff, 0x3004);
  assert.throws(() => checksec(mod), /Truncated ELF note/);
  fixture(); memory.writeUInt32LE(0xffffffff, 0x3014);
  assert.throws(() => checksec(mod), /Truncated ELF GNU property/);
});
test("one unreadable module does not discard healthy module checks", () => {
  const mod = fixture();
  context.Process = { enumerateModules: () => [{ ...mod, name: "bad.so", base: new Ptr(0x9000) }, mod] };
  const results = all();
  assert.equal(results.length, 2);
  assert.equal(typeof results[0].error, "string");
  assert.equal(results[1].relro, "full");
});
