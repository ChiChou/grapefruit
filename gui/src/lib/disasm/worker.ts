import { WASI, File, OpenFile, PreopenDirectory, ConsoleStdout } from "@bjorn3/browser_wasi_shim";
import type { Input } from "./types";

self.onmessage = async ({ data }: MessageEvent<Input>) => {
  try {
    const response = await fetch("/disasm/disasm.wasm");
    if (!response.ok) throw new Error("Disassembler assets are missing. Run npm run build:disasm.");
    const module = await WebAssembly.compile(await response.arrayBuffer());
    const stdout: string[] = [];
    const stderr: string[] = [];
    const wasi = new WASI(["igf-disasm", data.mode, data.address], [], [
      new OpenFile(new File([])),
      ConsoleStdout.lineBuffered((line) => stdout.push(line)),
      ConsoleStdout.lineBuffered((line) => stderr.push(line)),
      new PreopenDirectory("/work", new Map([["input", new File(new Uint8Array(data.data))], ["pointers", new File(new TextEncoder().encode(JSON.stringify(data.pointers ?? {})))]])),
    ], { debug: false });
    const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
    const status = wasi.start(instance as Parameters<WASI["start"]>[0]);
    if (status !== 0) throw new Error(stderr.join("\n") || `Disassembler exited with code ${status}`);
    self.postMessage({ result: JSON.parse(stdout.join("\n")) });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : String(error) });
  }
};
