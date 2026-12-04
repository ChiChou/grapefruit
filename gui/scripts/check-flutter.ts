import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { execute } from "../src/lib/flutter/runtime.ts";
import { inspect } from "../src/lib/lief/runtime.ts";

interface Snapshot {
  functions: { offset: number; size: number; name: string; library: string; class: string }[];
  classes: Record<string, string>;
  warnings: string[];
  exactVersion: boolean;
}

const module = await WebAssembly.compile(await readFile(new URL("../public/flutter/flutter.wasm", import.meta.url)));
const lief = await WebAssembly.compile(await readFile(new URL("../public/lief/lief.wasm", import.meta.url)));
await assert.rejects(execute(module, new Uint8Array([0, 1, 2]), "inspect"));
const fixtures = process.argv.slice(2);
assert.ok(fixtures.length, "Provide at least one Flutter AOT binary");
for (const path of fixtures) {
  const data = await readFile(path);
  const result = await execute<Snapshot>(module, data, "inspect");
  const image = await inspect(lief, data);
  assert.ok(result.functions.length > 0);
  assert.ok(Object.keys(result.classes).length > 0);
  for (const fn of result.functions) {
    assert.ok(fn.size > 0 && fn.offset >= 0 && fn.offset + fn.size <= data.length);
    assert.ok(fn.name && fn.library);
    assert.ok(image.sections.some((s) => s.permissions.includes("x") && fn.offset >= s.offset && fn.offset < s.offset + s.file_size), `Unmapped Dart function ${fn.name} at ${fn.offset}`);
  }
  console.log(path, { functions: result.functions.length, classes: Object.keys(result.classes).length, exactVersion: result.exactVersion, warnings: result.warnings.length });
}
