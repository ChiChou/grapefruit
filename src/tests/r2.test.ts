import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { describe, test, type TestContext } from "node:test";
import { R2Wasi } from "../lib/r2.ts";
import { asset } from "../lib/assets.ts";

const wasmBytes = await readFile(asset("radare2.wasm")).catch((error: NodeJS.ErrnoException) => {
  if (error.code !== "ENOENT") throw error;
  return undefined;
});
const pageSize = 4096;
const ret = 0xd65f03c0;
const mov = 0xd2800540;

async function memory(t: TestContext, pages: Record<number, Record<number, number>>) {
  assert(wasmBytes);
  const reads: { address: bigint; size: number }[] = [];
  const buffers = new Map(Object.entries(pages).map(([base, instructions]) => {
    const buffer = Buffer.alloc(pageSize);
    for (const [offset, opcode] of Object.entries(instructions)) buffer.writeUInt32LE(opcode, Number(offset));
    return [BigInt(base), buffer] as const;
  }));
  const r2 = new R2Wasi({
    wasmBytes, arch: "arm", bits: 64, pageSize, addressSpaceSize: 0x10000,
    async onReadRequest(address, size) {
      reads.push({ address, size });
      const parts: Buffer[] = [];
      for (let offset = 0; offset < size; offset += pageSize) {
        const page = buffers.get(address + BigInt(offset));
        if (!page) return null;
        parts.push(page);
      }
      return Buffer.concat(parts);
    },
  });
  t.after(() => r2.close());
  await r2.start();
  r2.rawCmd("e anal.cc=aapcs64; e anal.depth=64; e anal.hasnext=true");
  return { r2, reads };
}

describe("live r2 memory analysis", { skip: wasmBytes ? false : "Build radare2.wasm with npm run build:r2-wasm" }, () => {
  test("live analysis reads a valid function without requiring neighboring pages", async (t) => {
    const { r2, reads } = await memory(t, { 0x1000: { 0x100: ret } });
    const code = await r2.disassembleFunctionJson(0x1100n);
    assert.equal(code?.ops[0].type, "ret");
    assert.deepEqual(reads, [{ address: 0x1000n, size: pageSize }]);
  });

  test("live analysis retains a return at the end of readable memory", async (t) => {
    const { r2, reads } = await memory(t, { 0x1000: { 0xffc: ret } });
    const blocks = await r2.analyzeFunction(0x1ffcn);
    assert(blocks?.some((block) => block.addr === 0x1ffc && block.size === 4));
    assert(reads.every((read) => read.size === pageSize));
  });

  test("live analysis follows fallthrough across a page boundary", async (t) => {
    const { r2, reads } = await memory(t, { 0x1000: { 0xffc: mov }, 0x2000: { 0: ret } });
    const code = await r2.disassembleFunctionJson(0x1ffcn);
    assert(code?.ops.some((op: { addr: number; type: string }) => op.addr === 0x2000 && op.type === "ret"), JSON.stringify(code));
    assert.deepEqual(reads, [{ address: 0x1000n, size: pageSize }, { address: 0x2000n, size: pageSize }]);
  });

  test("live analysis follows a branch across an unreadable gap", async (t) => {
    const { r2, reads } = await memory(t, { 0x1000: { 0x100: 0x5400f800, 0x104: ret }, 0x3000: { 0: ret } });
    const graph = await r2.functionGraph(0x1100n);
    assert(graph?.blocks.some((block) => block.addr === 0x3000 && block.ops.some((op) => op.type === "ret")), JSON.stringify(graph));
    assert(reads.some((read) => read.address === 0x3000n));
    assert(reads.every((read) => read.size === pageSize));
  });

  test("live analysis returns no function when its initial page is unreadable", async (t) => {
    const { r2, reads } = await memory(t, {});
    assert.equal(await r2.analyzeFunction(0x1100n), null);
    assert.equal(await r2.analyzeFunction(0x1100n), null);
    assert.deepEqual(reads, [{ address: 0x1000n, size: pageSize }]);
  });

  test("live analysis honors an explicit read-ahead size and caches mapped pages", async (t) => {
    const { r2, reads } = await memory(t, { 0x1000: { 0x100: ret }, 0x2000: {} });
    assert(await r2.analyzeFunction(0x1100n, { mapAhead: pageSize }));
    assert(await r2.analyzeFunction(0x1100n));
    assert.deepEqual(reads, [{ address: 0x1000n, size: pageSize * 2 }]);
  });
});
