import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import {
  ConsoleStdout,
  File,
  OpenFile,
  PreopenDirectory,
  WASI,
} from "@bjorn3/browser_wasi_shim";
import { elf, macho } from "./fixtures/native.ts";
import { hermes as hbc } from "./fixtures/hermes.ts";

interface R2Exports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  malloc(size: number): number;
  free(ptr: number): void;
  r_core_new(): number;
  r_core_cmd_str(core: number, cmd: number): number;
  r_core_free(core: number): void;
}

const root = join(import.meta.dirname, "..", "..");
const wasm = process.argv[2] ?? join(root, "radare2.wasm");
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const dir = new PreopenDirectory("/work", new Map());
const stdin = new OpenFile(new File([]));
const stdout = ConsoleStdout.lineBuffered(() => {});
const stderr = ConsoleStdout.lineBuffered(() => {});
const wasi = new WASI(["radare2"], [], [stdin, stdout, stderr, dir]);
const module = await WebAssembly.compile(await readFile(wasm));
const imports = wasi.wasiImport as Record<string, WebAssembly.ImportValue>;
imports.sock_accept ??= (() => -1) as WebAssembly.ImportValue;
const instance = await WebAssembly.instantiate(module, {
  wasi_snapshot_preview1: imports,
});
wasi.initialize(instance as never);

const ex = instance.exports as R2Exports;
const core = ex.r_core_new();
if (!core) throw new Error("r_core_new() failed");

function alloc(value: string) {
  const bytes = encoder.encode(value + "\0");
  const ptr = ex.malloc(bytes.length);
  new Uint8Array(ex.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}

function read(ptr: number) {
  const bytes = new Uint8Array(ex.memory.buffer);
  let end = ptr;
  while (bytes[end]) end++;
  return decoder.decode(bytes.subarray(ptr, end));
}

function cmd(value: string) {
  const input = alloc(value);
  const output = ex.r_core_cmd_str(core, input);
  ex.free(input);
  const result = output ? read(output) : "";
  if (output) ex.free(output);
  return result;
}

try {
  cmd("e scr.color=0");
  const archs = JSON.parse(cmd("Laj")) as { name: string; arch: string }[];
  assert.deepEqual([...new Set(archs.map((item) => item.arch))].sort(), ["arm", "dalvik", "hbc", "none", "x86"], "Only mobile native and bytecode architectures may be bundled");
  console.log(`[r2-wasm] architectures: ${archs.map((item) => item.name).join(", ")}`);

  const flutter = cmd("r2flutter -V");
  if (!flutter.includes("r2flutter")) {
    throw new Error(`r2flutter command unavailable: ${JSON.stringify(flutter)}`);
  }

  const hermes = cmd("r2hermes-?");
  if (!hermes.includes("r2hermes")) {
    throw new Error(`r2hermes command unavailable: ${JSON.stringify(hermes)}`);
  }
  console.log(`[r2-wasm] plugins ready: ${flutter.trim()}, r2hermes`);

  const cases: [string, number, string, RegExp][] = [
    ["x86", 32, "b82a000000c3", /mov eax, (?:0x2a|42)/],
    ["x86", 64, "b82a000000c3", /mov eax, (?:0x2a|42)/],
    ["arm", 32, "2a00a0e31eff2fe1", /mov r0, (?:0x2a|42)/],
    ["arm", 16, "2a207047", /movs r0, (?:0x2a|42)/],
    ["arm", 64, "40058052c0035fd6", /mov w0, (?:0x2a|42)/],
    ["arm64e", 64, "3f2303d540058052bf2303d5c0035fd6", /paciasp/],
  ];
  for (const [arch, bits, hex, expected] of cases) {
    const bytes = Uint8Array.from(Buffer.from(hex, "hex"));
    const machine = arch === "x86" ? bits === 64 ? 62 : 3 : bits === 64 ? 183 : 40;
    const image = arch === "arm64e" ? macho(bytes) : elf(machine, bytes, bits === 64, bits === 16);
    dir.dir.contents.set("native", new File(new Uint8Array(image)));
    cmd("o--");
    cmd("o /work/native");
    const info = JSON.parse(cmd("ij"));
    assert.equal(info.bin.arch, arch === "arm64e" ? "arm" : arch);
    cmd(`e asm.bits=${bits}`);
    cmd("e asm.syntax=intel");
    const code = cmd(`pd 3 @ ${arch === "arm64e" ? "0x2000" : "0x1000"}`);
    assert.match(code, expected, `${arch}/${bits}: ${code}`);
    console.log(`[r2-wasm] ${arch}/${bits}: loaded and disassembled`);
  }
  cmd("o--");
  dir.dir.contents.set("hello.dex", new File(new Uint8Array(await readFile(join(import.meta.dirname, "fixtures", "hello.dex")))));
  cmd("o /work/hello.dex");
  assert.equal(JSON.parse(cmd("ij")).bin.arch, "dalvik");
  assert.match(cmd("pd 3 @ 0x22c"), /(?:move|const|return|iget)/);
  console.log("[r2-wasm] DEX: loaded and disassembled");
  cmd("o--");
  dir.dir.contents.set("main.hbc", new File(new Uint8Array(hbc())));
  cmd("o /work/main.hbc");
  assert.equal(JSON.parse(cmd("ij")).bin.arch, "hbc");
  const [entry] = JSON.parse(cmd("iej")) as { vaddr: number }[];
  assert(Number.isSafeInteger(entry?.vaddr), "Hermes entry point is missing");
  assert.match(cmd(`pd 2 @ ${entry.vaddr}`), /load_const_uint8 r0, 42/);
  console.log("[r2-wasm] Hermes: loaded and disassembled");

  const fixture = process.argv[3];
  if (fixture) {
    cmd("o--");
    dir.dir.contents.set("fixture", new File(new Uint8Array(await readFile(fixture))));
    cmd("o /work/fixture");
    for (const action of ["H", "f", "c", "z", "x", "S"]) {
      const value = cmd(`r2flutter -q -j${action}`);
      JSON.parse(value);
      console.log(`[r2-wasm] r2flutter -j${action}: ${value.slice(0, 200)}`);
    }
  }
} finally {
  ex.r_core_free(core);
}
