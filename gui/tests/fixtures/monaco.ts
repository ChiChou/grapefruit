import { editor, languages, typescript, Uri } from "monaco-editor";
import "../../src/lib/monaco";
import { javascript } from "../../src/lib/javascript-service";
import type { JavaScriptConfig } from "../../src/lib/javascript";

const views = new Map<string, editor.IStandaloneCodeEditor>();
const entries = new Map<string, () => void>();
Object.assign(window, {
  fixture: {
    mount(name: string, config: JavaScriptConfig, source: string) {
      const service = javascript(config);
      const host = document.createElement("div");
      host.style.cssText = "width:600px;height:180px";
      document.body.append(host);
      const model = editor.createModel(source, service.id, Uri.parse(`inmemory://test/${name}.js`));
      const view = editor.create(host, { model, ariaLabel: name, minimap: { enabled: false }, automaticLayout: true, fixedOverflowWidgets: true, quickSuggestions: false, wordBasedSuggestions: "off" });
      views.set(name, view);
      entries.set(name, () => { view.dispose(); model.dispose(); service.dispose(); host.remove(); });
    },
    dispose(name: string) { entries.get(name)?.(); entries.delete(name); views.delete(name); },
    peek(name: string) {
      const view = views.get(name)!;
      view.focus();
      view.setPosition({ lineNumber: 1, column: 3 });
      view.trigger("test", "editor.action.peekDefinition", {});
    },
    declarations() { return editor.getModels().filter((model) => model.uri.path.endsWith(".d.ts")).map((model) => ({ uri: model.uri.toString(), text: model.getValue() })); },
    markers(name: string) { return editor.getModelMarkers({ resource: Uri.parse(`inmemory://test/${name}.js`) }).map((marker) => ({ message: marker.message, code: marker.code })); },
    state() { return { languages: languages.getLanguages().length, compiler: typescript.javascriptDefaults.getCompilerOptions(), libs: typescript.javascriptDefaults.getExtraLibs() }; },
  },
});
