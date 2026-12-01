import type { Op } from "./types.ts";
export function connectors(ops: Op[], first: number, last: number) {
  const positions = new Map(ops.map((op, index) => [op.address, index]));
  const candidates = ops.flatMap((op, from) => {
    const to = op.target ? positions.get(op.target) : undefined;
    if (to === undefined || Math.abs(to - from) > 256 || Math.max(from, to) < first || Math.min(from, to) >= last) return [];
    return [{ from, to, target: op.target!, conditional: op.conditional, call: op.flow.includes("Call") }];
  }).sort((a, b) => Math.min(a.from, a.to) - Math.min(b.from, b.to));
  const lanes: number[] = [];
  return candidates.map((edge) => {
    let lane = lanes.findIndex((end) => end < Math.min(edge.from, edge.to));
    if (lane === -1) lane = Math.min(lanes.length, 7);
    lanes[lane] = Math.max(edge.from, edge.to);
    return { ...edge, lane };
  });
}
