import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { run } from "../src/lib/decompiler/runtime.ts";
import { target, type Target } from "../src/lib/decompiler.ts";
import { elf, macho } from "./fixtures/native.ts";

const root = join(import.meta.dirname, "..", "public");
const module = await WebAssembly.compile(await readFile(join(root, "kuna", "kuna.wasm")));
const bundle = JSON.parse(await readFile(join(root, "kuna", "specs.json"), "utf8"));
const families = new Set(Object.keys(bundle).map((path) => path.split("/")[2]));
assert.deepEqual([...families].sort(), ["AARCH64", "ARM", "x86"]);
const languages: string[] = [];
for (const [path, value] of Object.entries(bundle) as [string, string][]) {
  if (!path.endsWith(".ldefs")) continue;
  const xml = Buffer.from(value, "base64").toString();
  for (const [language] of xml.matchAll(/<language\b[\s\S]*?<\/language>/g)) {
    languages.push(language.match(/<language\b[^>]*\bid="([^"]+)"/)![1]);
    for (const [compiler] of language.matchAll(/<compiler\b[^>]*\/\s*>/g)) {
      assert.match(compiler, /id="(?:default|gcc|golang|apcs)"/, `Non-mobile compiler: ${compiler}`);
    }
    for (const [, name] of language.matchAll(/(?:slafile|processorspec|spec)="([^"]+)"/g)) {
      assert(bundle[path.replace(/[^/]+$/, name)], `Missing processor dependency ${name}`);
    }
  }
}
assert.deepEqual(languages.sort(), ["x86:LE:32:default", "x86:LE:64:default", "ARM:LE:32:v8", "ARM:LE:32:v8T", "AARCH64:LE:64:v8A", "AARCH64:LE:64:AppleSilicon"].sort());
assert(!Object.keys(bundle).some((path) => /(?:_be|AARCH64BE|win|borland|delphi)/.test(path)), "Unused processor/compiler files must not be bundled");
assert.equal(target("mips", 32), null);
assert.equal(target("x86", 16), null);
assert.equal(target("arm", 16), "thumb");
assert.equal(target("arm", 64), "arm64");

const cases: [Target, string][] = [
  ["x86", "b82a000000c3"],
  ["x64", "b82a000000c3"],
  ["arm", "2a00a0e31eff2fe1"],
  ["thumb", "2a207047"],
  ["arm64", "40058052c0035fd6"],
  ["arm64e", "3f2303d540058052bf2303d5c0035fd6"],
];
for (const [target, hex] of cases) {
  const data = Uint8Array.from(Buffer.from(hex, "hex")).buffer;
  const output = await run(module, bundle, { data, target, base: "0x1000", address: "0x1000" });
  assert.match(output, /return (?:42|0x2a);/, `${target}: ${output}`);
  console.log(`${target}: decompiled return 42`);
  const machine = target === "x86" ? 3 : target === "x64" ? 62 : target.startsWith("arm64") ? 183 : 40;
  const file = target === "arm64e" ? macho(new Uint8Array(data)) : elf(machine, new Uint8Array(data), target === "x64" || target === "arm64", target === "thumb");
  const source = await run(module, bundle, { data: file, target, address: target === "arm64e" ? "0x2000" : "0x1000", thumb: target === "thumb" });
  assert.match(source, /return (?:42|0x2a);/, `${target} file: ${source}`);
  console.log(`${target}: loaded executable and decompiled return 42`);
}

const ddc = await WebAssembly.compile(await readFile(join(root, "ddc", "ddc.wasm")));
const data = Uint8Array.from(await readFile(join(import.meta.dirname, "fixtures", "hello.dex"))).buffer;
const catalog = JSON.parse(await run(ddc, {}, { data, target: "dex", address: "0x0", operation: "catalog" }));
const method = (name: string) => {
  const entry = catalog.classes.find((entry: { name: string }) => entry.name.endsWith(name))?.methods.find((entry: { address: number }) => entry.address > 0);
  assert(entry, `Missing method body in ${name}`);
  return `0x${entry.address.toString(16)}`;
};
const java = await run(ddc, {}, { data, target: "dex", address: method("Greeter") });
assert.match(java, /class Greeter/);
assert.match(java, /return "hi " \+ this.name;/);
const hello = await run(ddc, {}, { data, target: "dex", address: method("Hello") });
assert.match(hello, /class Hello/);
assert.match(hello, /System.out.println\(new Greeter\("world"\).greet\(\)\)/);
await assert.rejects(run(ddc, {}, { data, target: "dex", address: "0xffffff" }), /No DEX method body/);
console.log("DEX: reconstructed Greeter and Hello by instruction offset; invalid method rejected");
