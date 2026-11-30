export function generate(code: string, scheme: string, signal: AbortSignal): Promise<string> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new Error("Cancelled")); return; }
    const worker = new Worker(new URL("./url-payload.worker.ts", import.meta.url), { type: "module" });
    const finish = (error?: Error, value?: string) => {
      clearTimeout(timer);
      signal.removeEventListener("abort", cancel);
      worker.terminate();
      if (error) reject(error); else resolve(value!);
    };
    const cancel = () => finish(new Error("Cancelled"));
    const timer = setTimeout(() => finish(new Error("Generation timed out (2 seconds).")), 2000);
    signal.addEventListener("abort", cancel, { once: true });
    worker.onmessage = ({ data }: MessageEvent<{ value?: string; error?: string }>) => {
      if (data.error) finish(new Error(data.error));
      else if (typeof data.value !== "string") finish(new Error("Return a URL string."));
      else finish(undefined, data.value);
    };
    worker.onerror = (event) => { event.preventDefault(); finish(new Error(event.message || "Generation failed.")); };
    worker.postMessage({ code, scheme });
  });
}
