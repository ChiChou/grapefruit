// Monaco 0.57 exposes these adapters as JavaScript without declarations.
// Keep this compatibility boundary together when upgrading Monaco.
declare module "monaco-editor/languages/features/typescript/languageFeatures.js" {
  import type { IDisposable, Uri, editor, languages, typescript } from "monaco-editor";
  type Worker = (...uris: Uri[]) => Promise<typescript.TypeScriptWorker>;
  export const SuggestAdapter: new (worker: Worker) => languages.CompletionItemProvider;
  export const SignatureHelpAdapter: new (worker: Worker) => languages.SignatureHelpProvider;
  export const QuickInfoAdapter: new (worker: Worker) => languages.HoverProvider;
  export const DocumentHighlightAdapter: new (worker: Worker) => languages.DocumentHighlightProvider;
  export const OutlineAdapter: new (worker: Worker) => languages.DocumentSymbolProvider;
  export const FormatAdapter: new (worker: Worker) => languages.DocumentRangeFormattingEditProvider;
  export const FormatOnTypeAdapter: new (worker: Worker) => languages.OnTypeFormattingEditProvider;
  export const RenameAdapter: new (worker: Worker) => languages.RenameProvider;
  export const CodeActionAdaptor: new (worker: Worker) => languages.CodeActionProvider;
  export const InlayHintsAdapter: new (worker: Worker) => languages.InlayHintsProvider;
  interface LibFiles {
    isLibFile(uri: Uri): boolean;
    getOrCreateModel(fileName: string): editor.ITextModel | null;
    fetchLibFilesIfNecessary(uris: Uri[]): Promise<void>;
  }
  export const LibFiles: new (worker: Worker) => LibFiles;
  export const DefinitionAdapter: new (libs: LibFiles, worker: Worker) => languages.DefinitionProvider;
  export const ReferenceAdapter: new (libs: LibFiles, worker: Worker) => languages.ReferenceProvider;
  export const DiagnosticsAdapter: new (
    libs: LibFiles,
    defaults: Pick<typescript.LanguageServiceDefaults, "getDiagnosticsOptions" | "onDidChange" | "onDidExtraLibsChange">,
    language: string,
    worker: Worker,
  ) => IDisposable;
}
declare module "monaco-editor/languages/definitions/javascript/javascript.js" {
  import type { languages } from "monaco-editor";
  export const conf: languages.LanguageConfiguration;
  export const language: languages.IMonarchLanguage;
}
