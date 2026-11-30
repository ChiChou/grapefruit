import type { typescript } from "monaco-editor";

export interface JavaScriptConfig {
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
