import type { Analysis, Op } from "./types.ts";

const next = (op: Op) => `0x${(BigInt(op.address) + 4n).toString(16)}`;
const branch = (op: Op) => op.flow === "Direct" || op.flow === "Indirect";
const falls = (op: Op) => op.conditional || ["None", "DirectCall", "IndirectCall", "SystemCall"].includes(op.flow);

export function graph(analysis: Analysis) {
  const addresses = new Set(analysis.ops.map((op) => op.address));
  const leaders = new Set<string>();
  if (analysis.ops[0]) leaders.add(analysis.ops[0].address);
  for (let i = 0; i < analysis.ops.length; i++) {
    const op = analysis.ops[i];
    if (branch(op) && op.target && addresses.has(op.target)) leaders.add(op.target);
    const after = analysis.ops[i + 1];
    if (after && (branch(op) || !falls(op) || after.address !== next(op))) leaders.add(after.address);
  }
  const blocks: Op[][] = [];
  for (const op of analysis.ops) {
    if (leaders.has(op.address)) blocks.push([]);
    blocks.at(-1)!.push(op);
  }
  const nodes = blocks.map((ops) => ({ id: ops[0].address, label: ops[0].address, lines: ops.map((op) => op.text) }));
  const edges: { from: string; to: string; type: "true" | "false" | "unconditional" }[] = [];
  for (const block of blocks) {
    const op = block.at(-1)!;
    const from = block[0].address;
    if (branch(op) && op.target && addresses.has(op.target)) edges.push({ from, to: op.target, type: op.conditional ? "true" : "unconditional" });
    if (falls(op) && addresses.has(next(op))) edges.push({ from, to: next(op), type: op.conditional ? "false" : "unconditional" });
  }
  return { nodes, edges };
}
