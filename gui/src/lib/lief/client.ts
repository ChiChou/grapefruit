import type { Image } from "./types";

export function inspect(data: ArrayBuffer, signal: AbortSignal): Promise<Image> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    const finish = (error?: Error, result?: Image) => {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      worker.terminate();
      if (error) reject(error);
      else resolve(result!);
    };
    const abort = () => finish(new DOMException("Analysis cancelled", "AbortError"));
    const timer = setTimeout(() => finish(new Error("Executable parsing exceeded 60 seconds")), 60_000);
    signal.addEventListener("abort", abort, { once: true });
    worker.onmessage = ({ data }: MessageEvent<{ result?: Image; error?: string }>) => finish(data.error ? new Error(data.error) : undefined, data.result);
    worker.onerror = (error) => finish(new Error(error.message || "Executable parser failed"));
    worker.postMessage(data);
  });
}
