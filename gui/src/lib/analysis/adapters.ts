import { index } from "./references.ts";
import hbcUrl from "r2hermes-wasm/dist/hbc.wasm?url";
import { client } from "./worker.ts";
import { address } from "./model.ts";
import type { Analysis, File, Item, Kind } from "./types.ts";
import type { AnalysisData, HBCXrefs } from "./hermes";
import { parseIc } from "../r2/hooks";
import * as flutter from "../flutter-aot";
import * as decompiler from "../decompiler";
import { parse, buildCfg } from "../hermes-asm";
import { archive } from "./archive.ts";

function hex(item: Item) {
  if (item.address === undefined || !Number.isSafeInteger(item.address) || item.address < 0) throw new Error("Invalid address");
  return address(item.address);
}

export async function open(file: File, kind: Kind, signal: AbortSignal, names: Record<string, string> = {}): Promise<Analysis> {
  signal.throwIfAborted();
  if (kind === "archive") return archive(file.data);
  const worker = kind === "hermes"
    ? new Worker(new URL("../hbc.worker.ts", import.meta.url), { type: "module" })
    : new Worker(new URL("../r2/worker.ts", import.meta.url), { type: "module" });
  const rpc = client(worker);
  const dispose = () => rpc.dispose();
  signal.addEventListener("abort", dispose, { once: true });
  try {
    if (kind === "hermes") {
      worker.postMessage({ type: "init-url", url: hbcUrl });
      const buffer = file.data.slice(0);
      await rpc.call({ type: "open", buffer }, [buffer]);
      const data = await rpc.call<AnalysisData & { xrefs: HBCXrefs }>({ type: "analyze" });
      const functions = data.functions.map((f): Item => ({ id: String(f.id), name: f.name || `function ${f.id}`, address: f.offset, detail: `${f.paramCount} args / ${f.size} B` }));
      const strings = data.strings.map((s) => ({ id: String(s.index), name: s.value, address: s.offset, detail: s.kind }));
      const refs = index(functions, strings, data.xrefs);
      const cache = new Map<string, Promise<string>>();
      const code = (type: "disassemble" | "decompile", item: Item) => {
        const key = `${type}:${item.id}`;
        const existing = cache.get(key);
        if (existing) return existing;
        const result = rpc.call<string>({ type, funcId: Number(item.id) });
        cache.set(key, result);
        if (cache.size > 64) cache.delete(cache.keys().next().value!);
        void result.catch(() => { if (cache.get(key) === result) cache.delete(key); });
        return result;
      };
      const disassemble = async (item: Item) => (await code("disassemble", item)).split("\n").filter((line) => !/^\s*(?:@ offset |Bytecode listing|={3,})/.test(line)).join("\n").trim();
      return {
        language: "javascript",
        hermes: { functions: data.functions, strings: data.strings },
        export: (mode) => rpc.call<string>({ type: mode === "disassembly" ? "disassemble" : "decompile" }),
        info: { format: "Hermes", ...data.info },
        lists: { functions, strings },
        disassemble,
        decompile: (item) => code("decompile", item),
        graph: async (item) => buildCfg(parse(await disassemble(item))),
        uses: refs.uses,
        references: async (item, section) => refs.references(item, section),
        dispose,
      };
    }
    const cmd = (command: string) => rpc.call<string>({ type: "cmd", command });
    const runtime = {
      init: () => rpc.call<void>({ type: "init" }),
      loadFile: (name: string, data: ArrayBuffer, opts?: { analyze?: boolean }) => rpc.call<void>({ type: "loadFile", name, data, analyze: opts?.analyze }, [data]),
      cmd,
    };
    if (kind === "flutter") {
      const data = await flutter.analyze(file.name, file.data, {}, runtime);
      const functions = data.functions.map((f): Item => ({ id: address(f.addr), name: f.name, address: f.addr, detail: f.signature }));
      const strings = data.strings.map((s, i): Item => ({ id: String(s.ref ?? i), name: s.value ?? "", address: s.addr ?? s.ref, detail: s.category }));
      return {
        flutter: data,
        info: { format: "Flutter AOT", ...data.header, components: data.sbom.components?.length ?? 0, componentInventoryComplete: data.sbom.complete, componentInventoryNote: data.sbom.note },
        lists: {
          functions, strings,
          components: (data.sbom.components ?? []).map((entry, i) => ({ id: String(i), name: entry.name, detail: [entry.type, entry.version, entry.confidence, entry.evidence, entry.source].filter((value) => value !== undefined && value !== null).join(" / ") })),
          xrefs: data.xrefs.map((ref, i) => ({ id: String(i), name: `${ref.src.name ?? ref.src.type} references ${ref.dst.name ?? ref.dst.type}`, detail: `${ref.kind} / ${ref.origin}`, address: ref.src.addr })),
          types: data.classes.map((c) => ({ id: String(c.ref), name: c.name ?? `class ${c.class_id}`, address: c.ref, detail: [c.library?.name, c.super?.name].filter(Boolean).join(" / "), members: c.methods?.filter((m) => m.entry !== undefined).map((m) => ({ id: address(m.entry!), name: m.name ?? m.signature ?? "method", address: m.entry })) })),
        },
        disassemble: (item) => cmd(`pd 64 @ ${hex(item)}`),
        references: async (item) => data.xrefs.filter((ref) => ref.dst.addr === item.address || ref.dst.ref === item.address).map((ref, i) => ({ id: ref.src.addr !== undefined ? address(ref.src.addr) : String(i), name: ref.src.name ?? ref.src.type, address: ref.src.addr, detail: ref.kind })),
        dispose,
      };
    }
    await runtime.init();
    await runtime.loadFile(file.name, file.data.slice(0));
    const rename = async (item: Item, name: string) => {
      if (!/^[A-Za-z_$][\w.$:]*$/.test(name)) throw new Error("Use letters, digits, underscores, dots, colons or dollar signs for a symbol name.");
      await cmd(`afn ${name} @ ${hex(item)}`);
    };
    for (const [id, name] of Object.entries(names)) if (/^0x[\da-f]+$/i.test(id)) await rename({ id, name, address: Number(id) }, name);
    const json = async (command: string) => JSON.parse(await cmd(command));
    const info = await json("ij");
    const functions: Item[] = (await json("aflj") ?? []).map((f: { offset?: number; addr?: number; name?: string; size?: number }) => {
      const addr = f.offset ?? f.addr ?? 0;
      return { id: address(addr), name: f.name ?? address(addr), address: addr, detail: `${f.size ?? 0} B` };
    });
    const classes = parseIc(await cmd("ic"));
    const types = classes.map((cls): Item => ({ id: cls.addr, name: cls.name, detail: `${cls.superclass}\n${cls.fields.map((f) => f.signature).join("\n")}`, members: cls.methods.map((m) => ({ id: m.addr, name: m.name, address: Number(m.addr), detail: m.signature })) }));
    for (const cls of types) for (const method of cls.members ?? []) if (!functions.some((fn) => fn.id === method.id)) functions.push({ ...method, name: `${cls.name}.${method.name}` });
    const strings: Item[] = (await json("izj") ?? []).map((s: { vaddr: number; string: string }, i: number) => ({ id: String(i), name: s.string, address: s.vaddr }));
    const entries = async (command: string): Promise<Item[]> => (await json(command) ?? []).map((item: { name?: string; vaddr?: number; plt?: number; size?: number; type?: string }, i: number) => ({ id: String(i), name: item.name ?? String(i), address: item.vaddr ?? item.plt, detail: JSON.stringify(item, null, 2) }));
    const sections = await entries("iSj");
    const imports = await entries("iij");
    const exports = await entries("iEj");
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
      lists: { functions, strings, ...(types.length ? { types } : {}), sections, imports, exports },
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
      references: async (item) => (await json(`axtj @ ${hex(item)}`) ?? []).map((ref: { from: number; fcn_addr?: number; fcn_name?: string }) => ({ id: address(ref.fcn_addr ?? ref.from), name: ref.fcn_name ?? address(ref.from), address: ref.fcn_addr ?? ref.from, detail: address(ref.from) })),
      dispose,
    };
  } catch (error) {
    signal.removeEventListener("abort", dispose);
    dispose();
    throw error;
  }
}
