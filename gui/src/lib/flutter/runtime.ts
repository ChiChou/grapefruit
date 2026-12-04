import { WASI, File, OpenFile, PreopenDirectory, ConsoleStdout } from "@bjorn3/browser_wasi_shim";

export async function execute<T>(module: WebAssembly.Module, data: Uint8Array, operation: string, id?: number): Promise<T> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const wasi = new WASI(["igf-flutter", operation, String(id ?? 0)], [], [
    new OpenFile(new File([])),
    ConsoleStdout.lineBuffered((line) => stdout.push(line)),
    ConsoleStdout.lineBuffered((line) => stderr.push(line)),
    new PreopenDirectory("/work", new Map([["input", new File(data)]])),
  ], { debug: false });
  const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
  let status: number;
  try {
    status = wasi.start(instance as Parameters<WASI["start"]>[0]);
  } catch (error) {
    throw new Error(stderr.join("\n") || "Flutter analysis failed", { cause: error });
  }
  if (status !== 0) throw new Error(stderr.join("\n") || "Flutter analysis failed");
  return JSON.parse(stdout.join("\n")) as T;
}
