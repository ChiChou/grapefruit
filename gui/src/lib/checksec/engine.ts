import { inspect } from "../lief/runtime";
import { evaluate } from "../../../../agent/src/common/checksec/index";
import { facts } from "./lief";
import type { Report } from "./types";
let engine: Promise<WebAssembly.Module> | undefined;
export async function analyze(data: ArrayBuffer): Promise<Report> {
  engine ??= (async () => {
    const response = await fetch(`${import.meta.env.BASE_URL}lief/lief.wasm`);
    if (!response.ok) throw new Error(`LIEF unavailable: ${response.status}`);
    return WebAssembly.compile(await response.arrayBuffer());
  })().catch((error) => { engine = undefined; throw error; });
  const result = await inspect(await engine, new Uint8Array(data), true);
  return { slices: result.slices.map((image) => evaluate(facts(image))) };
}
