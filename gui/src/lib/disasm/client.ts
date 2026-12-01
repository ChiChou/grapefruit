import type { Input } from "./types";

export function run<T>(input: Input, signal: AbortSignal): Promise<T> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    const finish = (error?: Error, result?: T) => {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      worker.terminate();
      if (error) reject(error);
      else resolve(result!);
    };
    const abort = () => finish(new DOMException("Analysis cancelled", "AbortError"));
    const timer = setTimeout(() => finish(new Error("Analysis exceeded 60 seconds")), 60_000);
    signal.addEventListener("abort", abort, { once: true });
    worker.onmessage = ({ data }: MessageEvent<{ result?: T; error?: string }>) => finish(data.error ? new Error(data.error) : undefined, data.result);
    worker.onerror = (event) => finish(new Error(event.message || "Analysis worker failed"));
    worker.postMessage(input);
  });
}
