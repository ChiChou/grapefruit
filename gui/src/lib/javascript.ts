import type { typescript } from "monaco-editor";

export interface JavaScriptConfig {
  globals?: string[];
  compilerOptions?: typescript.CompilerOptions;
  diagnostics?: typescript.DiagnosticsOptions;
  libs?: Record<string, string>;
}

export const browser: JavaScriptConfig = {
  compilerOptions: { lib: ["esnext", "dom", "dom.iterable"] },
};

export const urlScript: JavaScriptConfig = {
  ...browser,
  libs: { "scheme.d.ts": "declare const scheme: string;" },
  diagnostics: { diagnosticCodesToIgnore: [1108] },
};

export const globalNames = "Object.getOwnPropertyNames(globalThis)";

export const once = { staleTime: Infinity, gcTime: Infinity, retry: false, refetchOnMount: false, refetchOnWindowFocus: false, refetchOnReconnect: false } as const;
