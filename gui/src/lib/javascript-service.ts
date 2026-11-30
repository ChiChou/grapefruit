import { editor, languages, typescript, Uri, type IDisposable } from "monaco-editor";
import { conf, language } from "monaco-editor/languages/definitions/javascript/javascript.js";
import * as adapters from "monaco-editor/languages/features/typescript/languageFeatures.js";
import TypeScriptWorker from "monaco-editor/language/typescript/ts.worker.js?worker";
import type { JavaScriptConfig } from "./javascript";

let next = 0;
const idle: string[] = [];

export function javascript(config: JavaScriptConfig = {}) {
  const id = idle.pop() ?? `igf-javascript-${++next}`;
  if (!languages.getLanguages().some((entry) => entry.id === id)) languages.register({ id });
  const extraLibs = Object.fromEntries(Object.entries(config.libs ?? {}).map(([name, content]) => [
    Uri.from({ scheme: "inmemory", authority: id, path: `/types/${name}` }).toString(), { content, version: 1 },
  ]));
  const declarations: editor.ITextModel[] = [];
  let client: editor.MonacoWebWorker<typescript.TypeScriptWorker> | undefined;
  let disposed = false;
  const worker = async (...uris: Uri[]) => {
    if (disposed) throw new Error("JavaScript editor was disposed");
    if (!client) {
      const thread = new TypeScriptWorker();
      // Monaco 0.57's TS worker expects its bootstrap message, then createData.
      thread.postMessage("ignore");
      thread.postMessage({
        compilerOptions: {
          target: typescript.ScriptTarget.ESNext, allowJs: true, allowNonTsExtensions: true,
          lib: ["esnext"], ...config.compilerOptions,
        },
        extraLibs,
        inlayHintsOptions: {},
      });
      client = editor.createWebWorker<typescript.TypeScriptWorker>({ worker: thread, keepIdleModels: true });
    }
    return client.withSyncedResources(uris);
  };
  const standard = new adapters.LibFiles(worker);
  const libs = {
    isLibFile: (uri: Uri) => standard.isLibFile(uri),
    fetchLibFilesIfNecessary: (uris: Uri[]) => standard.fetchLibFilesIfNecessary(uris),
    getOrCreateModel(fileName: string) {
      if (disposed) return null;
      const uri = Uri.parse(fileName);
      if (standard.isLibFile(uri)) return standard.getOrCreateModel(fileName);
      const existing = editor.getModel(uri);
      if (existing) return existing;
      const source = extraLibs[fileName];
      if (!source) return null;
      const model = editor.createModel(source.content, id, uri);
      declarations.push(model);
      return model;
    },
  };
  const disposables: IDisposable[] = [
    languages.setLanguageConfiguration(id, conf),
    languages.setMonarchTokensProvider(id, language),
    languages.registerCompletionItemProvider(id, new adapters.SuggestAdapter(worker)),
    languages.registerSignatureHelpProvider(id, new adapters.SignatureHelpAdapter(worker)),
    languages.registerHoverProvider(id, new adapters.QuickInfoAdapter(worker)),
    languages.registerDocumentHighlightProvider(id, new adapters.DocumentHighlightAdapter(worker)),
    languages.registerDocumentSymbolProvider(id, new adapters.OutlineAdapter(worker)),
    languages.registerDefinitionProvider(id, new adapters.DefinitionAdapter(libs, worker)),
    languages.registerReferenceProvider(id, new adapters.ReferenceAdapter(libs, worker)),
    languages.registerRenameProvider(id, new adapters.RenameAdapter(worker)),
    languages.registerDocumentRangeFormattingEditProvider(id, new adapters.FormatAdapter(worker)),
    languages.registerOnTypeFormattingEditProvider(id, new adapters.FormatOnTypeAdapter(worker)),
    languages.registerCodeActionProvider(id, new adapters.CodeActionAdaptor(worker)),
    languages.registerInlayHintsProvider(id, new adapters.InlayHintsAdapter(worker)),
    new adapters.DiagnosticsAdapter(libs, {
      getDiagnosticsOptions: () => ({ onlyVisible: true, ...config.diagnostics }),
      onDidChange: () => ({ dispose() {} }),
      onDidExtraLibsChange: () => ({ dispose() {} }),
    }, id, worker),
  ];
  return {
    id,
    dispose() {
      if (disposed) return;
      disposed = true;
      for (const model of declarations) model.dispose();
      for (const item of disposables.reverse()) item.dispose();
      client?.dispose();
      idle.push(id);
    },
  };
}
