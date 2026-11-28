import type { Pixels } from "./apple-image";

interface Response {
  result?: Pixels | null;
  error?: string;
}

export function decodeImage(
  data: ArrayBuffer,
  name: string,
  signal?: AbortSignal,
): Promise<Pixels | null> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const worker = new Worker(new URL("./image.worker.ts", import.meta.url), { type: "module" });
    const finish = (error?: Error, result?: Pixels | null) => {
      signal?.removeEventListener("abort", abort);
      worker.terminate();
      if (error) reject(error);
      else resolve(result ?? null);
    };
    const abort = () => finish(new DOMException("Aborted", "AbortError"));
    signal?.addEventListener("abort", abort, { once: true });
    worker.onerror = (event) => {
      event.preventDefault();
      finish(new Error(event.message || "Image decoder failed"));
    };
    worker.onmessage = ({ data: response }: MessageEvent<Response>) => {
      if (response.error) finish(new Error(response.error));
      else finish(undefined, response.result);
    };
    worker.postMessage({ data, name }, { transfer: [data] });
  });
}
