export type Target = "x86" | "x64" | "arm" | "thumb" | "arm64" | "arm64e";

export interface Input {
  data: ArrayBuffer;
  target: Target | "dex";
  address: string;
  operation?: "index" | "catalog" | `method:${string}`;
  base?: string;
  thumb?: boolean;
}

export function target(arch: string, bits: number): Target | null {
  if (arch === "arm64e") return "arm64e";
  if (arch === "arm64" || arch === "aarch64") return "arm64";
  if (arch === "thumb") return "thumb";
  if (arch === "arm") return bits === 64 ? "arm64" : bits === 16 ? "thumb" : bits === 32 ? "arm" : null;
  if (arch === "x64" || arch === "x86_64") return "x64";
  if (arch === "ia32") return "x86";
  if (arch === "x86") return bits === 64 ? "x64" : bits === 32 ? "x86" : null;
  return null;
}

export function decompile(input: Input, signal: AbortSignal): Promise<string> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./decompiler.worker.ts", import.meta.url), { type: "module" });
    const finish = (error?: Error, code?: string) => {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      worker.terminate();
      if (error) reject(error);
      else resolve(code ?? "");
    };
    const abort = () => finish(new DOMException("Decompilation cancelled", "AbortError"));
    const timer = setTimeout(() => finish(new Error("Decompilation exceeded 60 seconds")), 60_000);
    signal.addEventListener("abort", abort, { once: true });
    worker.onmessage = ({ data }: MessageEvent<{ code?: string; error?: string }>) =>
      finish(data.error ? new Error(data.error) : undefined, data.code);
    worker.onerror = (event) => finish(new Error(event.message || "Decompiler worker failed"));
    worker.postMessage(input);
  });
}
