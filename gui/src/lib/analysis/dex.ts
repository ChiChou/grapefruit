import { cache, cached } from "./store";
import { digest } from "../disasm/store";
import { decompile } from "../decompiler";
import { address } from "./model";
import type { Analysis, File, Item, Section } from "./types";
import type { Op } from "../disasm/types";
import { graph, type Instruction as Flow } from "./dex-graph";


interface Instruction extends Flow {
  pc: number;
  size: number;
  opcode: number;
  text: string;
  reference: { kind: "method" | "string" | "type" | "field"; id: number } | null;
}
interface Body {
  id: number;
  flags: number;
  size: number | null;
  address: number | null;
  registers: number | null;
  instructions: Instruction[];
}
interface Index {
  version: string;
  strings: { id: number; value: string }[];
  methods: { id: number; class: string; name: string; descriptor: string }[];
  classes: { id: number; name: string; superclass: string; flags: number; fields: { id: number; name: string; type: string; flags: number }[]; methods: Body[] }[];
}

export function matches(data: ArrayBuffer) {
  const bytes = new Uint8Array(data, 0, Math.min(8, data.byteLength));
  return bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 10;
}

export async function open(file: File, signal: AbortSignal, names: Record<string, string> = {}): Promise<Analysis> {
  const fingerprint = await digest(file.data);
  const version = `dex:ad622702:2:${fingerprint}`;
  const request = async <T>(operation: "catalog" | "index" | `method:${string}`): Promise<T> => {
    signal.throwIfAborted();
    const key = `${version}:${operation}`;
    const saved = await cached<T>(file.id, key).catch(() => undefined);
    signal.throwIfAborted();
    if (saved !== undefined) return saved;
    const result = JSON.parse(await decompile({ data: file.data, target: "dex", address: "0x0", operation }, signal)) as T;
    signal.throwIfAborted();
    await cache(file, key, result).catch(() => {});
    return result;
  };
  const data = await request<Index>("catalog");
  signal.throwIfAborted();
  const bodies = new Map(data.classes.flatMap((cls) => cls.methods.map((body) => [body.id, body] as const)));
  const methods = new Map(data.methods.map((method): [number, Item] => {
    const body = bodies.get(method.id);
    return [method.id, { id: body?.address == null ? `method:${method.id}` : address(body.address),
      name: names[body?.address == null ? `method:${method.id}` : address(body.address)] ?? `${method.class}.${method.name}`, detail: method.descriptor, address: body?.address ?? undefined, size: body?.size ?? undefined, flags: body?.flags }];
  }));
  const functions = [...bodies.keys(), ...[...methods.keys()].filter((id) => !bodies.has(id))].map((id) => methods.get(id)!);
  const bodyById = new Map([...bodies].map(([id, body]) => [methods.get(id)!.id, body]));
  const strings = data.strings.map((value): Item => ({ id: String(value.id), name: value.value }));
  const types = data.classes.map((cls): Item => ({ id: String(cls.id), name: cls.name,
    classInfo: { superclass: cls.superclass, fields: cls.fields },
    detail: `extends ${cls.superclass}\n${cls.fields.map((field) => `${field.type} ${field.name}`).join("\n")}`,
    members: cls.methods.map((method) => methods.get(method.id)!) }));
  const ref = (instruction: Instruction): { section: Section; item: Item } | undefined => {
    const value = instruction.reference;
    if (!value) return;
    const item = value.kind === "method" ? methods.get(value.id) : value.kind === "string" ? strings[value.id] : value.kind === "type" ? types.find((type) => type.id === String(value.id)) : undefined;
    if (item) return { section: value.kind === "method" ? "functions" : value.kind === "string" ? "strings" : "types", item };
  };
  const uses = (item: Item) => {
    const result = new Map<string, { section: Section; item: Item }>();
    for (const instruction of bodyById.get(item.id)?.instructions ?? []) {
      const target = ref(instruction);
      if (target) result.set(`${target.section}:${target.item.id}`, target);
    }
    return [...result.values()];
  };
  const scope = (item: Item) => {
    if (bodyById.has(item.id)) return item;
    return functions.find((fn) => fn.address !== undefined && item.address !== undefined && item.address >= fn.address && item.address < fn.address + (fn.size ?? 0)) ?? item;
  };
  const sections: Item[] = [];
  const header = new DataView(file.data);
  for (const [name, offset, width] of [["Strings", 56, 4], ["Types", 64, 4], ["Prototypes", 72, 12], ["Fields", 80, 8], ["Methods", 88, 8], ["Classes", 96, 32], ["Data", 104, 1]] as const) {
    const count = header.getUint32(offset, true), start = header.getUint32(offset + 4, true);
    if (count && start + count * width <= file.data.byteLength) sections.push({ id: `section:${offset}`, name, address: start, size: count * width, detail: `${count} entries` });
  }
  let queue: Promise<unknown> = Promise.resolve();
  const pending = new Map<string, Promise<Body | undefined>>();
  const decoded = new Set<string>();
  const load = (item: Item): Promise<Body | undefined> => {
    const fn = scope(item);
    const body = bodyById.get(fn.id);
    if (body?.address == null || decoded.has(fn.id)) return Promise.resolve(body);
    let task = pending.get(fn.id);
    if (!task) {
      task = queue.then(() => request<Body>(`method:${fn.id}`))
        .then((result) => {
          bodyById.set(fn.id, result);
          decoded.add(fn.id);
          return result;
        }).finally(() => pending.delete(fn.id));
      pending.set(fn.id, task);
      queue = task.catch(() => {});
    }
    return task;
  };
  let reverse: Promise<Map<string, Item[]>> | undefined;
  const references = () => reverse ??= request<Index>("index")
    .then(async (index) => {
      const result = new Map<string, Item[]>();
      let count = 0;
      for (const cls of index.classes) for (const body of cls.methods) {
        const fn = methods.get(body.id)!;
        bodyById.set(fn.id, body);
        decoded.add(fn.id);
        for (const target of uses(fn)) {
          const key = `${target.section}:${target.item.id}`;
          const list = result.get(key) ?? [];
          list.push(fn);
          result.set(key, list);
        }
        if (++count % 128 === 0) {
          await new Promise((resolve) => setTimeout(resolve, 0));
          signal.throwIfAborted();
        }
      }
      return result;
    }).catch((error) => { reverse = undefined; throw error; });
  const instructions = async (item: Item): Promise<Op[]> => {
    const body = await load(item);
    if (body?.address == null) return [];
    return body.instructions.map((op) => {
      const from = address(body.address! + op.pc * 2);
      const target = ref(op)?.item.address;
      return { address: from, bytes: Array.from(new Uint8Array(file.data, body.address! + op.pc * 2, op.size * 2), (b) => b.toString(16).padStart(2, "0")).join(""), text: op.text,
        target: op.targets.length ? address(body.address! + op.targets[0] * 2) : null,
        conditional: op.branch && op.fallsThrough, flow: op.branch ? "jump" : "none",
        refs: [...op.targets.map((pc) => ({ from, to: address(body.address! + pc * 2), kind: "jump" as const })), ...(target === undefined ? [] : [{ from, to: address(target), kind: "call" as const }])] };
    });
  };
  return {
    bytecode: true, instructions, referenceKey: version,
    rename: async (item, name) => { const fn = methods.get(bodyById.get(scope(item).id)?.id ?? -1); if (fn) fn.name = name; },
    language: "java", info: { format: "DEX", version: data.version, classes: types.length, methods: functions.length },
    lists: { functions, types, strings, imports: functions.filter((item) => item.address === undefined), sections },
    disassemble: async (item, options) => {
      const ops = await instructions(item);
      return ops.length ? ops.map((op) => `${op.address}  ${options?.bytes ? op.bytes + "  " : ""}${op.text}${op.refs?.length ? " ; " + op.refs.map((ref) => ref.to).join(", ") : ""}`).join("\n") : `${item.name}${item.detail ?? ""}\n// No bytecode (external, native or abstract method)`;
    },
    decompile: async (item, signal) => {
      signal.throwIfAborted();
      if (item.address === undefined) return `${item.name}${item.detail ?? ""};\n// No bytecode (external, native or abstract method)`;
      const fn = scope(item);
      const key = `${version}:java:${fn.id}`;
      const saved = await cached<string>(file.id, key).catch(() => undefined);
      signal.throwIfAborted();
      if (saved !== undefined) return saved;
      const code = await decompile({ data: file.data, target: "dex", address: address(fn.address!) }, signal);
      signal.throwIfAborted();
      await cache(file, key, code).catch(() => {});
      return code;
    },
    uses: async (item) => { await load(item); return uses(scope(item)); },
    graph: async (item) => graph((await load(item))?.instructions ?? []),
    references: async (item, section) => (await references()).get(`${section === "imports" ? "functions" : section}:${scope(item).id}`) ?? [],
    dispose() {},
  };
}
