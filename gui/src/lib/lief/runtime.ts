import { WASI, File, OpenFile, PreopenDirectory, ConsoleStdout } from "@bjorn3/browser_wasi_shim";
import type { Image } from "./types.ts";

export function inspect(module: WebAssembly.Module, data: Uint8Array): Promise<Image>;
export function inspect(module: WebAssembly.Module, data: Uint8Array, all: true): Promise<{ slices: Image[] }>;
export async function inspect(module: WebAssembly.Module, data: Uint8Array, all = false): Promise<Image | { slices: Image[] }> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const wasi = new WASI(all ? ["igf-lief", "--all"] : ["igf-lief"], [], [
    new OpenFile(new File([])),
    ConsoleStdout.lineBuffered((line) => stdout.push(line)),
    ConsoleStdout.lineBuffered((line) => stderr.push(line)),
    new PreopenDirectory("/work", new Map([["input", new File(data)]])),
  ], { debug: false });
  const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
  const status = wasi.start(instance as Parameters<WASI["start"]>[0]);
  if (status !== 0) throw new Error(stderr.join("\n") || "Unable to parse executable");
  return JSON.parse(stdout.join("\n")) as Image;
}
