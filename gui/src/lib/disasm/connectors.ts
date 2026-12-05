import type { Op } from "./types.ts";
export function connectors(ops: Op[], first: number, last: number, distance = 256) {
  const positions = new Map(ops.map((op, index) => [op.address, index]));
  const candidates = ops.flatMap((op, from) => {
    const targets = new Set([...(op.target ? [op.target] : []), ...(op.refs ?? []).filter((ref) => ref.kind === "jump").map((ref) => ref.to)]);
    return [...targets].flatMap((target) => {
      const to = positions.get(target);
      if (to === undefined || Math.abs(to - from) > distance || Math.max(from, to) < first || Math.min(from, to) >= last) return [];
      return [{ from, to, target, conditional: op.conditional, call: /call/i.test(op.flow) }];
    });
  }).sort((a, b) => Math.min(a.from, a.to) - Math.min(b.from, b.to));
  const lanes: number[] = [];
  return candidates.map((edge) => {
    let lane = lanes.findIndex((end) => end < Math.min(edge.from, edge.to));
    if (lane === -1) lane = Math.min(lanes.length, 7);
    lanes[lane] = Math.max(edge.from, edge.to);
    return { ...edge, lane };
  });
}
