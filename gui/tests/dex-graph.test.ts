import { it } from "node:test";
import assert from "node:assert/strict";
import { graph, type Instruction } from "../src/lib/analysis/dex-graph.ts";

const insn = (pc: number, patch: Partial<Instruction> = {}): Instruction => ({ pc, size: 1, text: `instruction ${pc}`, targets: [], branch: false, fallsThrough: true, ...patch });

it("builds conditional blocks with correct fallthrough and terminal edges", () => {
  const result = graph([insn(0), insn(1, { targets: [4], branch: true }), insn(2, { targets: [0], branch: true, fallsThrough: false }), insn(3, { fallsThrough: false }), insn(4, { fallsThrough: false })])!;
  assert.equal(result.nodes.length, 4);
  assert.deepEqual(result.nodes[0].lines, ["instruction 0", "instruction 1"]);
  assert.deepEqual(result.edges, [
    { from: "pc:0", to: "pc:4", type: "true" },
    { from: "pc:0", to: "pc:2", type: "false" },
    { from: "pc:2", to: "pc:0", type: "unconditional" },
  ]);
});

it("keeps switch cases and defaults but does not invent payload or invalid-target nodes", () => {
  const result = graph([insn(0, { size: 3, targets: [4, 7, 7, 99], branch: true }), insn(3, { fallsThrough: false }), insn(4, { fallsThrough: false }), insn(7, { fallsThrough: false })])!;
  assert.deepEqual(result.edges.map((edge) => edge.to), ["pc:4", "pc:7", "pc:3"]);
  assert.equal(result.nodes.length, 4);
  assert.equal(graph([]), null);
});
