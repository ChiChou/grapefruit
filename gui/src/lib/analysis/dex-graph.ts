import type { Graph } from "./types.ts";

export interface Instruction {
  pc: number;
  size: number;
  text: string;
  targets: number[];
  branch: boolean;
  fallsThrough: boolean;
}

export function graph(instructions: Instruction[]): Graph | null {
  if (!instructions.length) return null;
  const valid = new Set(instructions.map((instruction) => instruction.pc));
  const leaders = new Set([instructions[0].pc]);
  for (const instruction of instructions) {
    for (const target of instruction.targets) if (valid.has(target)) leaders.add(target);
    if (instruction.branch || !instruction.fallsThrough) {
      const next = instruction.pc + instruction.size;
      if (valid.has(next)) leaders.add(next);
    }
  }
  const blocks: Instruction[][] = [];
  for (const instruction of instructions) {
    if (!blocks.length || leaders.has(instruction.pc)) blocks.push([]);
    blocks.at(-1)!.push(instruction);
  }
  const id = (pc: number) => `pc:${pc}`;
  const owners = new Map(blocks.flatMap((block) => block.map((instruction) => [instruction.pc, id(block[0].pc)] as const)));
  const edges: Graph["edges"] = [];
  for (const block of blocks) {
    const last = block.at(-1)!;
    const from = id(block[0].pc);
    for (const target of new Set(last.targets)) {
      const to = owners.get(target);
      if (to) edges.push({ from, to, type: last.fallsThrough ? "true" : "unconditional" });
    }
    if (last.fallsThrough) {
      const to = owners.get(last.pc + last.size);
      if (to) edges.push({ from, to, type: last.branch ? "false" : "unconditional" });
    }
  }
  return { nodes: blocks.map((block) => ({ id: id(block[0].pc), label: `:${block[0].pc.toString(16).padStart(4, "0")}`, lines: block.map((instruction) => instruction.text) })), edges };
}
