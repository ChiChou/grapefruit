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
