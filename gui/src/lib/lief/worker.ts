import { inspect } from "./runtime";
self.onmessage = async ({ data }: MessageEvent<ArrayBuffer>) => {
  try {
    const response = await fetch("/lief/lief.wasm");
    if (!response.ok) throw new Error("LIEF assets are missing. Run npm run build:lief.");
    const module = await WebAssembly.compile(await response.arrayBuffer());
    self.postMessage({ result: await inspect(module, new Uint8Array(data)) });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : String(error) });
  }
};
