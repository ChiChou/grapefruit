import type { Image } from "../lief/types";

export function index(data: ArrayBuffer, image: Image, signal: AbortSignal, persistent = true): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    let worker: Worker | undefined;
    const finish = (error?: Error, result?: ArrayBuffer) => {
      clearTimeout(start); signal.removeEventListener("abort", abort); worker?.terminate();
      if (error) reject(error); else resolve(result!);
    };
    const abort = () => finish(new DOMException("Reference scan cancelled", "AbortError"));
    const start = setTimeout(() => {
      try {
        signal.throwIfAborted();
        worker = new Worker(new URL("./index.worker.ts", import.meta.url), { type: "module" });
        worker.onmessage = ({ data }) => { if (data.error) finish(new Error(data.error)); else if (data.result) finish(undefined, data.result); };
        worker.onerror = (event) => finish(new Error(event.message || "Reference scan failed"));
        worker.postMessage({ data, image, persistent });
      } catch (error) { finish(error as Error); }
    }, 0);
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  });
}
