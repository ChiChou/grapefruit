import { index as strings } from "./strings-client";
import { index } from "../disasm/index-client";
import { lookup } from "../disasm/index-cache";
import { inspect } from "../lief/client";
import type { Image, Region, Symbol } from "../lief/types";
import { run } from "../disasm/client";
import { graph } from "../disasm/graph";
import type { Op } from "../disasm/types";
import * as decompiler from "../decompiler";
import type { Analysis, File, Item } from "./types";
import { address } from "./model";

function optional(value: string) {
  const result = Number(value);
  return value.trim() && Number.isSafeInteger(result) && result >= 0 ? result : undefined;
}

function number(value: string) {
  const result = optional(value);
  if (result === undefined) throw new Error("Address exceeds the supported range");
  return result;
}

export function region(image: Image, addr: number): Region | undefined {
  return image.sections.find((s) => { const start = optional(s.address); return start !== undefined && addr >= start && addr - start < s.file_size; });
}

export function functions(image: Image): Item[] {
  const entries = new Map<number, Symbol>();
  for (const fn of image.functions) {
    const addr = optional(fn.address);
    if (addr === undefined) continue;
    if (region(image, addr)?.permissions.includes("x")) entries.set(addr, fn);
  }
  const entry = optional(image.info.entry);
  if (entry !== undefined && region(image, entry)?.permissions.includes("x") && !entries.has(entry)) entries.set(entry, { name: "entry", address: address(entry) });
  return [...entries].sort(([a], [b]) => a - b).map(([addr, fn], i, sorted) => {
    const section = region(image, addr)!;
    const end = Math.min(number(section.address) + section.file_size, sorted[i + 1]?.[0] ?? Infinity);
    const size = fn.size ? Math.min(fn.size, end - addr) : end - addr;
    return { id: address(addr), name: fn.name || `sub_${addr.toString(16)}`, address: addr, detail: `${size} B`, size };
  });
}

export async function open(file: File, signal: AbortSignal, names: Record<string, string>, parsed?: Image): Promise<Analysis> {
  const controller = new AbortController();
  const combined = AbortSignal.any([signal, controller.signal]);
  const image = parsed ?? await inspect(file.data, combined);
  const encrypted = image.info.format === "Mach-O" && !!image.commands?.some((command) => /ENCRYPTION_INFO/.test(command.type) && typeof command.fields?.crypt_id === "number" && command.fields.crypt_id !== 0);
  const restricted = encrypted ? "Encrypted Mach-O: code analysis is unavailable. Load commands, metadata, raw bytes and metadata-based Checksec checks remain available." : undefined;
  const fns = encrypted ? [] : functions(image);
  const scope = (item: Item) => fns.find((fn) => fn.id === item.id)
    ?? fns.find((fn) => item.address !== undefined && fn.address !== undefined && fn.size !== undefined && item.address >= fn.address && item.address < fn.address + fn.size)
    ?? item;
  const symbols = new Map([...image.symbols, ...image.imports, ...image.exports].filter((s) => s.name && optional(s.address) !== undefined).map((s) => [number(s.address), s.name]));
  for (const fn of fns) symbols.set(fn.address!, names[fn.id] ?? fn.name);
  const arm64 = /^(ARM64|AARCH64)$/.test(image.info.arch);
  const stringIndex = encrypted ? undefined : strings(file.data, image, combined, file.saved !== false);
  void stringIndex?.catch(() => {});
  const references = arm64 && !encrypted ? index(file.data, image, combined, file.saved !== false) : undefined;
  void references?.catch(() => {});
  const cache = new Map<string, Promise<Op[]>>();
  const ops = (item: Item) => {
    const key = item.id;
    const existing = cache.get(key);
    if (existing) return existing;
    const result = (async () => {
      if (restricted) throw new Error(restricted);
      if (!arm64) throw new Error("Code views currently support ARM64 executables");
      const fn = scope(item);
      const addr = fn.address ?? number(fn.id);
      const section = region(image, addr);
      if (!section?.permissions.includes("x")) throw new Error("Address is outside an executable section");
      const offset = section.offset + addr - number(section.address);
      const size = Math.min(fn.size ?? 4096, section.file_size - (addr - number(section.address)));
      if (size > 1024 * 1024) throw new Error("Function exceeds the 1 MiB code analysis limit");
      if (offset + size > file.data.byteLength || size < 4) throw new Error("Code range extends outside the file");
      return run<Op[]>({ mode: "linear", address: address(addr), data: file.data.slice(offset, offset + size - size % 4) }, combined);
    })();
    cache.set(key, result);
    if (cache.size > 64) cache.delete(cache.keys().next().value!);
    void result.catch(() => cache.delete(key));
    return result;
  };
  const items = (values: Symbol[], prefix: string): Item[] => values.map((s, i) => ({ id: `${prefix}:${i}`, name: s.name, address: optional(s.address), detail: JSON.stringify(s) }));
  return {
    image,
    restricted,
    strings: stringIndex,
    referenceKey: crypto.randomUUID(),
    references: references ? async (item) => lookup(await references, item.address ?? number(item.id)).map((ref) => {
      const fn = scope({ id: address(ref.from), name: address(ref.from), address: ref.from });
      return { id: address(ref.from), address: ref.from, name: symbols.get(ref.from) ?? fn.name, detail: `${ref.kind} · ${address(ref.from)}` };
    }) : undefined,
    instructions: encrypted ? undefined : ops,
    linear: arm64 && !encrypted ? {
      read: async (target, size, signal) => {
        signal.throwIfAborted();
        const addr = number(target);
        const section = region(image, addr);
        if (!section || !Number.isSafeInteger(size) || size < 1 || size > 1024 * 1024 || addr + size > number(section.address) + section.file_size) throw new Error("Read is outside the file-backed section");
        const offset = section.offset + addr - number(section.address);
        if (offset + size > file.data.byteLength) throw new Error("Read is outside the file");
        return file.data.slice(offset, offset + size);
      },
      decode: (target, data, signal) => run<Op[]>({ mode: "linear", address: target, data }, AbortSignal.any([combined, signal])),
      symbol: (target) => { const addr = optional(target); return addr === undefined ? undefined : symbols.get(addr); },
    } : undefined,
    language: "c",
    info: { ...image.info, ...(encrypted ? { encrypted: true } : {}) },
    lists: {
      ...(!encrypted ? { functions: fns } : {}),
      sections: image.sections.map((s, i) => ({ id: `section:${i}`, name: s.name, address: optional(s.address), detail: JSON.stringify(s) })),
      imports: items(image.imports, "import"),
      exports: items(image.exports, "export"),
      symbols: items(image.symbols, "symbol"),
      relocations: items(image.relocations, "relocation"),
      segments: image.segments.map((s, i) => ({ id: `segment:${i}`, name: s.name, address: optional(s.address), detail: JSON.stringify(s) })),
      libraries: image.libraries.map((name, i) => ({ id: `library:${i}`, name })),
      ...(image.commands ? { commands: image.commands.map((c, i) => ({ id: `command:${i}`, name: c.type, detail: JSON.stringify(c) })) } : {}),
    },
    disassemble: async (item, options) => (await ops(item)).map((op) => {
      const refs = op.refs?.map((ref) => `${ref.to}${optional(ref.to) !== undefined && symbols.has(Number(ref.to)) ? ` <${symbols.get(Number(ref.to))}>` : ""}`).join(", ");
      return `${op.address}  ${options?.bytes ? `${op.bytes}  ` : ""}${op.text}${refs ? ` ; ${refs}` : ""}`;
    }).join("\n"),
    decompile: arm64 && !encrypted ? (item, signal) => { const fn = scope(item); return decompiler.decompile({ data: file.data, target: "arm64", address: address(fn.address ?? number(fn.id)) }, AbortSignal.any([combined, signal])); } : undefined,
    graph: arm64 && !encrypted ? async (item) => {
      const instructions = await ops(item);
      const result = graph({ ops: instructions, xrefs: [], truncated: false });
      return { ...result, nodes: result.nodes.map((node) => {
        const start = instructions.findIndex((op) => op.address === node.id);
        const block = instructions.slice(start, start + node.lines.length);
        return { ...node, addresses: block.map((op) => op.address), links: block.map((op) => op.refs?.[0]?.to) };
      }) };
    } : undefined,
    dispose: () => { controller.abort(); cache.clear(); },
  };
}
