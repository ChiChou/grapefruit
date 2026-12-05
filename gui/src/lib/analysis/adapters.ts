import { open as hermes } from "../hermes/analysis";
import { open as native } from "./native";
import { client } from "./worker.ts";
import { address } from "./model.ts";
import type { Analysis, File, Item, Kind } from "./types.ts";
import { parseIc } from "./classes";
import { open as flutter } from "../flutter/analysis";
import * as decompiler from "../decompiler";
import { archive } from "./archive.ts";

function hex(item: Item) {
  if (item.address === undefined || !Number.isSafeInteger(item.address) || item.address < 0) throw new Error("Invalid address");
  return address(item.address);
}

export async function open(file: File, kind: Kind, signal: AbortSignal, names: Record<string, string> = {}): Promise<Analysis> {
  signal.throwIfAborted();
  if (kind === "hex") return { info: { format: "Raw data" }, lists: {}, disassemble: async () => { throw new Error("Code analysis is unavailable for raw data"); }, dispose() {} };
  if (kind === "archive") return archive(file.data);
  const magic = new Uint8Array(file.data, 0, Math.min(4, file.data.byteLength));
  const dex = magic[0] === 0x64 && magic[1] === 0x65 && magic[2] === 0x78 && magic[3] === 0x0a;
  if (kind === "native" && !dex) return native(file, signal, names);
  if (kind === "hermes") return hermes(file, signal);
  if (kind === "flutter") return flutter(file, signal, names);
  const worker = new Worker(new URL("../r2/worker.ts", import.meta.url), { type: "module" });
  const rpc = client(worker);
  const dispose = () => rpc.dispose();
  signal.addEventListener("abort", dispose, { once: true });
  try {
    const cmd = (command: string) => rpc.call<string>({ type: "cmd", command });
    const runtime = {
      init: () => rpc.call<void>({ type: "init" }),
      loadFile: (name: string, data: ArrayBuffer, opts?: { analyze?: boolean }) => rpc.call<void>({ type: "loadFile", name, data, analyze: opts?.analyze }, [data]),
      cmd,
    };
    await runtime.init();
    await runtime.loadFile(file.name, file.data.slice(0), { analyze: false });
    const rename = async (item: Item, name: string) => {
      if (!/^[A-Za-z_$][\w.$:]*$/.test(name)) throw new Error("Use letters, digits, underscores, dots, colons or dollar signs for a symbol name.");
      await cmd(`afn ${name} @ ${hex(item)}`);
    };
    const json = async (command: string) => JSON.parse(await cmd(command));
    const info = await json("ij");
    const candidate = Number(info?.core?.offset ?? info?.bin?.baddr ?? 0);
    const entry = Number.isSafeInteger(candidate) && candidate >= 0 ? candidate : 0;
    const functions: Item[] = [{ id: address(entry), name: names[address(entry)] ?? "entry", address: entry }];
    const entries = async (command: string): Promise<Item[]> => (await json(command) ?? []).map((item: { name?: string; vaddr?: number; plt?: number; size?: number; type?: string }, i: number) => ({ id: String(i), name: item.name ?? String(i), address: item.vaddr ?? item.plt, detail: JSON.stringify(item, null, 2) }));
    let hydration: Promise<Partial<Analysis["lists"]>> | undefined;
    const hydrate = () => hydration ??= (async () => {
      await cmd("aa");
      for (const [id, name] of Object.entries(names)) if (/^0x[\da-f]+$/i.test(id)) await rename({ id, name, address: Number(id) }, name);
      const [rawFunctions, rawClasses, rawStrings, sections, imports, exports] = await Promise.all([json("aflj"), cmd("ic"), json("izj"), entries("iSj"), entries("iij"), entries("iEj")]);
      const analyzed: Item[] = (rawFunctions ?? []).map((f: { offset?: number; addr?: number; name?: string; size?: number }) => {
        const addr = f.offset ?? f.addr ?? 0;
        const id = address(addr);
        return { id, name: names[id] ?? f.name ?? id, address: addr, detail: `${f.size ?? 0} B` };
      });
      const types = parseIc(rawClasses).map((cls): Item => ({ id: cls.addr, name: cls.name, detail: `${cls.superclass}\n${cls.fields.map((f) => f.signature).join("\n")}`, members: cls.methods.map((m) => ({ id: m.addr, name: m.name, address: Number(m.addr), detail: m.signature })) }));
      const complete = analyzed.length ? analyzed : functions;
      for (const cls of types) for (const method of cls.members ?? []) if (!complete.some((fn) => fn.id === method.id)) complete.push({ ...method, name: `${cls.name}.${method.name}` });
      const strings: Item[] = (rawStrings ?? []).map((s: { vaddr: number; string: string }, i: number) => ({ id: String(i), name: s.string, address: s.vaddr }));
      return { functions: complete, strings, ...(types.length ? { types } : {}), sections, imports, exports };
    })();
    const arch = info?.bin?.arch ?? "";
    const bits = info?.bin?.bits ?? 0;
    const isDex = arch === "dalvik" || /dex/i.test(info?.bin?.type ?? "");
    const target = isDex ? "dex" : decompiler.target(arch, bits);
    return {
      language: isDex ? "java" : "c",
      native: { cmd, rename },
      info: {
        format: info.bin?.bclass ?? info.core?.format,
        arch, bits, cpu: info.bin?.cpu, machine: info.bin?.machine,
        os: info.bin?.os, language: info.bin?.lang, endian: info.bin?.endian,
        type: info.bin?.type, stripped: info.bin?.stripped,
        pic: info.bin?.pic, canary: info.bin?.canary, nx: info.bin?.nx,
        crypto: info.bin?.crypto, signed: info.bin?.signed,
      },
      lists: { functions },
      hydrate,
      disassemble: (item, options) => cmd(`e asm.bytes=${!!options?.bytes}; e asm.nbytes=8; s ${hex(item)}; af; pdf`),
      decompile: target ? (item, signal) => decompiler.decompile({ data: file.data, target, address: hex(item) }, signal) : undefined,
      graph: async (item) => {
        const [fn] = await json(`s ${hex(item)}; af; agfj`);
        if (!fn?.blocks) return null;
        type Block = { addr: number; jump?: number; fail?: number; ops?: { disasm?: string }[] };
        return {
          nodes: fn.blocks.map((b: Block) => ({ id: address(b.addr), label: address(b.addr), lines: b.ops?.map((op) => op.disasm ?? "") ?? [] })),
          edges: (fn.blocks as Block[]).flatMap((b) => [
            ...(b.jump === undefined ? [] : [{ from: address(b.addr), to: address(b.jump), type: b.fail === undefined ? "unconditional" as const : "true" as const }]),
            ...(b.fail === undefined ? [] : [{ from: address(b.addr), to: address(b.fail), type: "false" as const }]),
          ]),
        };
      },
      references: async (item) => (await json(`axtj @ ${hex(item)}`) ?? []).map((ref: { from: number; fcn_name?: string; opcode?: string; type?: string }) => ({ id: address(ref.from), name: ref.fcn_name ?? ref.opcode ?? address(ref.from), address: ref.from, detail: [ref.type, ref.opcode].filter(Boolean).join(" / ") })),
      dispose,
    };
  } catch (error) {
    signal.removeEventListener("abort", dispose);
    dispose();
    throw error;
  }
}
