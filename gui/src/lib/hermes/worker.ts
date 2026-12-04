import { execute } from "./runtime";
self.onmessage = async ({ data }: MessageEvent<{ bytes: ArrayBuffer; operation: string; id?: number }>) => {
  try {
    const response = await fetch("/hermes/hermes.wasm");
    if (!response.ok) throw new Error("Hermes assets are missing. Run npm run build:hermes.");
    const module = await WebAssembly.compile(await response.arrayBuffer());
    self.postMessage({ result: await execute(module, new Uint8Array(data.bytes), data.operation, data.id) });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : String(error) });
  }
};
