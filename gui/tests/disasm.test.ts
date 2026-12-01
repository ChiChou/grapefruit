import { it } from "node:test";
import assert from "node:assert/strict";
import "fake-indexeddb/auto";
import * as store from "../src/lib/disasm/store.ts";
import { graph } from "../src/lib/disasm/graph.ts";
import type { Analysis, Annotation, Op } from "../src/lib/disasm/types.ts";

it("stores analysis separately from user edits and keeps address identities isolated", async () => {
  const analysis: Analysis = { ops: [], xrefs: [], truncated: false };
  const note: Annotation = { name: "handler", comment: "Called from dispatch" };
  await store.write("analysis", "snapshot-a", analysis);
  await store.write("annotations", "module-a:20", note);
  await store.write("analysis", "snapshot-a", { ...analysis, truncated: true });
  assert.deepEqual(await store.read("annotations", "module-a:20"), note);
  assert.equal(await store.read("annotations", "module-b:20"), undefined);
  assert.deepEqual(await store.read("analysis", "snapshot-a"), { ...analysis, truncated: true });
});

it("forms basic blocks and conditional edges without rounding high addresses", () => {
  const base = 0xffff000000001000n;
  const addr = (offset: number) => `0x${(base + BigInt(offset)).toString(16)}`;
  const op = (offset: number, flow = "None", target: string | null = null, conditional = false): Op => ({ address: addr(offset), flow, target, conditional, bytes: "", text: flow });
  const result = graph({ ops: [op(0), op(4, "Direct", addr(16), true), op(8), op(12, "Direct", addr(16)), op(16, "Return")], xrefs: [], truncated: false });
  assert.deepEqual(result.nodes.map((n) => n.id), [addr(0), addr(8), addr(16)]);
  assert.deepEqual(result.edges, [
    { from: addr(0), to: addr(16), type: "true" },
    { from: addr(0), to: addr(8), type: "false" },
    { from: addr(8), to: addr(16), type: "unconditional" },
  ]);
});


it("indexes symbols by relative address and replaces only C identifiers", async () => {
  const { lookup, symbolize } = await import("../src/lib/disasm/symbols.ts");
  const index = lookup([{ offset: "100", name: "dispatch", size: 32, kind: "function" }, { offset: "200", name: "handler", size: 8, kind: "function" }], 0xffff000000000000n);
  assert.equal(index.name("0xffff000000000104"), "dispatch+0x4");
  assert.equal(index.name("0xffff000000000130"), undefined);
  assert.equal(symbolize('sub_ffff000000000200(); "sub_ffff000000000200"; // sub_ffff000000000200', index.exact), 'handler(); "sub_ffff000000000200"; // sub_ffff000000000200');
  await store.write("symbols", "fixture-symbols", [{ offset: "100", name: "dispatch", size: 32, kind: "function" }]);
  assert.deepEqual(await store.read("symbols", "fixture-symbols"), [{ offset: "100", name: "dispatch", size: 32, kind: "function" }]);
});

it("keeps segment bounds exact at high addresses and excludes neighboring segments", async () => {
  const { bounds } = await import("../src/lib/disasm/range.ts");
  const result = bounds("0xffff000000000104", 0xffff000000000000n, { format: "ELF", base: "0x0", identity: null, sections: [], segments: [{ name: "text", address: "0x100", size: "0x200", offset: 0, file_size: 512 }] }, null, 16384);
  assert.deepEqual(result, { start: "0xffff000000000100", end: "0xffff000000000300", name: "text" });
});


it("validates absolute and relative hex jumps without losing address precision", async () => {
  const { jump } = await import("../src/lib/disasm/jump.ts");
  const start = 0xffff000000000000n, end = start + 0x1000n;
  assert.equal(jump("+20", "0xffff000000000400", start, end), "0xffff000000000420");
  assert.equal(jump("-0X10", "0xffff000000000400", start, end), "0xffff0000000003f0");
  assert.equal(jump(" ffff000000000ffc ", "0xffff000000000400", start, end), "0xffff000000000ffc");
  for (const value of ["", "xyz", "0x", "++20", "1.5", "1e+4"]) assert.throws(() => jump(value, "0xffff000000000400", start, end), /hex address/);
  for (const value of ["-404", "+c00", "0xffff000000001000"]) assert.throws(() => jump(value, "0xffff000000000400", start, end), /within this module/);
  assert.throws(() => jump("+1", "0xffff000000000400", start, end), /aligned/);
});


it("renders multiline notes independently of source comments and maps display rows to source", async () => {
  const { render } = await import("../src/lib/disasm/comments.ts");
  const code = "  call(); // original\n  // generated comment\n  return;";
  const result = render(code, [
    { line: 1, source: "  call(); // original", text: "first\nsecond" },
    { line: 2, source: "  // generated comment", text: "separate note" },
  ]);
  assert.equal(result.text, "  // first\n  // second\n  call(); // original\n  // separate note\n  // generated comment\n  return;");
  assert.deepEqual(result.source, [1, 1, 1, 2, 2, 3]);
  assert.deepEqual(result.annotated, [true, true, false, true, false, false]);
  assert.equal(render(code, [{ line: 1, source: "changed", text: "stale" }]).text, code);
});

it("opens existing comments for replacement, including inline and consecutive lines", async () => {
  const { existing, render } = await import("../src/lib/disasm/comments.ts");
  const code = '  call("https://example"); // original\n  // first\n  // second\n  return;';
  const inline = existing(code, 1);
  assert.equal(inline.text, "original");
  const block = existing(code, 3);
  assert.deepEqual(block, { line: 2, end: 3, source: "  // first\n  // second", text: "first\nsecond", replace: true });
  const result = render(code, [{ ...inline, text: "edited\nmore" }, { ...block, text: "replacement" }]);
  assert.equal(result.text, '  // edited\n  // more\n  call("https://example");\n  // replacement\n  return;');
  assert.deepEqual(result.source, [1, 1, 1, 2, 4]);
  assert.equal(render(code, [{ ...inline, text: "" }]).text.split("\n")[0], '  call("https://example");');
  assert.equal(existing('  call("// string"); /* // block */', 1).replace, false);
});

it("computes sampled entropy and identifies headers without radare2", async () => {
  const { entropy, format } = await import("../src/lib/disasm/overview.ts");
  assert.deepEqual(entropy(new Uint8Array()), []);
  assert.deepEqual(entropy(new Uint8Array(64), 1), [0]);
  assert.deepEqual(entropy(Uint8Array.from({ length: 256 }, (_, i) => i), 1), [8]);
  assert.equal(format(Uint8Array.of(0x7f, 0x45, 0x4c, 0x46).buffer), "ELF");
  assert.equal(format(Uint8Array.of(0xcf, 0xfa, 0xed, 0xfe).buffer), "Mach-O");
  assert.equal(format(Uint8Array.of(0x4d, 0x5a, 0, 0).buffer), "PE");
});
