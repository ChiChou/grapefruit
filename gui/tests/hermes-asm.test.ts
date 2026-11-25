import { it } from "node:test";
import assert from "node:assert/strict";
import { findJumps, parse, type Line } from "../src/lib/hermes-asm.ts";

it("assigns separate lanes to overlapping forward and backward branches", () => {
  const jumps = findJumps(parse("0x0: jmp 0x4\n0x1: jmp 0x3\n0x2: ret r0\n0x3: jmp 0x1\n0x4: ret r0\n0x5: jmp 0x6\n0x6: ret r0"));
  assert.equal(jumps.length, 4);
  assert.equal(new Set(jumps.slice(0, 3).map((jump) => jump.column)).size, 3);
  assert.equal(jumps[3].column, 0);
});

it("handles a large branch inventory with bounded lanes", () => {
  const lines: Line[] = Array.from({ length: 10_000 }, (_, i) => ({ type: "instruction", address: `0x${i.toString(16)}`, opcode: i === 9999 ? "ret" : "jmp", operands: [`0x${(i + 1).toString(16)}`] }));
  const jumps = findJumps(lines);
  assert.equal(jumps.length, 9999);
  assert.equal(Math.max(...jumps.map((jump) => jump.column)), 1);
});
