import { execute } from "./client";
import { index } from "../analysis/references";
import { parse, buildCfg } from "../hermes-asm";
import type { Analysis, File, Item } from "../analysis/types";
import type { HBCFunction, HBCString, HBCXrefs } from "../analysis/hermes";

interface Instruction { address: number; offset: number; size: number; name: string; jump: boolean; operands: { kind: string; value: number }[] }
interface Metadata { info: Record<string, unknown>; functions: HBCFunction[]; strings: HBCString[]; xrefs: HBCXrefs }
interface Module { module_id: number; function_id: number; name: string | null; dependencies: number[]; exports: Record<string, number>; roles: { param_count: number } }
const hex = (value: number) => `0x${value.toString(16)}`;

export async function open(file: File, signal: AbortSignal): Promise<Analysis> {
  const controller = new AbortController();
  const combined = AbortSignal.any([signal, controller.signal]);
  const data = await execute<Metadata>(file.data, "inspect", combined);
  const functions = data.functions.map((f): Item => ({ id: String(f.id), name: f.name || `function ${f.id}`, address: f.offset, size: f.size, detail: `${f.paramCount} args / ${f.size} B` }));
  const strings = data.strings.map((s): Item => ({ id: String(s.index), name: s.value, detail: s.kind }));
  const refs = index(functions, strings, data.xrefs);
  const cache = new Map<string, Promise<string>>();
  const disassemble = (item: Item) => {
    const prior = cache.get(item.id);
    if (prior) return prior;
    const result = execute<Instruction[]>(file.data, "instructions", combined, Number(item.id)).then((ops) => ops.map((op) => {
      const closure = /^(Create(?:Async|Generator)?Closure|CallDirect)/.test(op.name);
      const operands = op.operands.map((operand, i) => {
        if (operand.kind.startsWith("Reg")) return `r${operand.value}`;
        if (operand.kind.startsWith("Addr")) return hex(op.address + operand.value);
        if (/^UInt\d+S$/.test(operand.kind)) return JSON.stringify(data.strings[operand.value]?.value ?? `string #${operand.value}`);
        if (closure && i === op.operands.length - 1) {
          const fn = data.functions[operand.value];
          if (fn) return hex(fn.offset);
        }
        return String(operand.value);
      });
      const name = op.name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
      return `${hex(op.address)}: ${name} ${operands.join(", ")}`;
    }).join("\n"));
    cache.set(item.id, result);
    if (cache.size > 64) cache.delete(cache.keys().next().value!);
    void result.catch(() => cache.delete(item.id));
    return result;
  };
  return {
    hermes: { functions: data.functions, strings: data.strings },
    language: "javascript",
    info: data.info,
    lists: { functions, strings },
    hydrate: data.strings.some((s) => s.value === "__d") ? async () => {
      try {
        const modules = await execute<Module[]>(file.data, "modules", combined);
        const byId = new Map(modules.map((module) => [module.module_id, module]));
        const label = (id: number) => byId.get(id)?.name ?? `Module ${id}`;
        return { modules: modules.map((module): Item => ({
          id: String(module.module_id), name: label(module.module_id),
          properties: { "Module ID": module.module_id, Factory: functions[module.function_id]?.name ?? `Function ${module.function_id}`, "Factory parameters": module.roles.param_count, Dependencies: module.dependencies.length, "Recovered function exports": Object.keys(module.exports).length },
          members: [
            ...(functions[module.function_id] ? [{ ...functions[module.function_id], name: `Factory: ${functions[module.function_id].name}` }] : []),
            ...Object.entries(module.exports).flatMap(([name, id]) => functions[id] ? [{ ...functions[id], name: `Export: ${name}` }] : []),
          ],
          links: module.dependencies.filter((id) => byId.has(id)).map((id) => ({ label: `Dependency: ${label(id)}`, location: { section: "modules", item: String(id) } })),
          detail: module.dependencies.filter((id) => !byId.has(id)).map((id) => `Unresolved dependency: ${id}`).join("\n"),
        })) };
      } catch (error) {
        combined.throwIfAborted();
        data.info.moduleAnalysisError = error instanceof Error ? error.message : String(error);
        return {};
      }
    } : undefined,
    disassemble,
    decompile: (item, signal) => execute<string>(file.data, "decompile", AbortSignal.any([combined, signal]), Number(item.id)),
    graph: async (item) => buildCfg(parse(await disassemble(item))),
    references: async (item, section) => refs.references(item, section),
    uses: refs.uses,
    dispose: () => { controller.abort(); cache.clear(); },
  };
}
