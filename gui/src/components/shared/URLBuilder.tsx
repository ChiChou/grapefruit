import { Loading } from "@/components/shared/Loading";
import { useEffect, useRef, useState } from "react";
import type { BeforeMount, OnMount } from "@monaco-editor/react";
import Editor from "@/components/shared/CodeEditor";
import type { editor, languages, Position } from "monaco-editor";
import { useTranslation } from "react-i18next";
import { Play, RotateCcw, Send } from "lucide-react";
import { Spinner } from "@/components/ui/spinner";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useTheme } from "@/components/providers/ThemeProvider";
import { generate } from "@/lib/url-payload";

export interface Draft {
  url: string;
  code?: string;
  mode?: string;
  result?: { code: string; input: string; url: string };
}

const setup: BeforeMount = (monaco) => {
  if (monaco.languages.getLanguages().some((language: languages.ILanguageExtensionPoint) => language.id === "igf-url")) return;
  monaco.languages.register({ id: "igf-url" });
  monaco.languages.setMonarchTokensProvider("igf-url", { tokenizer: { root: [
    [/^[\w+.-]+:/, "type"], [/%[\da-fA-F]{2}/, "number"], [/[?&#=]/, "delimiter"],
  ] } });
};

const options = {
  minimap: { enabled: false }, fontSize: 13, wordWrap: "on" as const,
  scrollBeyondLastLine: false, automaticLayout: true, padding: { top: 12, bottom: 12 },
  folding: false, renderLineHighlight: "none" as const, overviewRulerLanes: 0,
  wordBasedSuggestions: "off" as const, fixedOverflowWidgets: true,
};

export function URLBuilder({ value, initial, schemes, pending, change, send }: {
  value: Draft;
  initial: string;
  schemes: string[];
  pending: boolean;
  change(patch: Partial<Draft>): void;
  send(url: string): void;
}) {
  const { t } = useTranslation();
  const { theme } = useTheme();
  const mode = value.mode ?? "url";
  const script = mode === "javascript";
  const code = value.code ?? 'const payload = JSON.stringify({ message: "hello" });\nreturn url + "?data=" + encodeURIComponent(btoa(payload));';
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const job = useRef<AbortController | null>(null);
  const completions = useRef<{ dispose(): void } | null>(null);
  const editorRef = useRef<Parameters<OnMount>[0] | null>(null);
  const callbacks = useRef({ run, send: () => send(output) });
  const protocols = useRef(schemes);
  protocols.current = schemes;
  const result = value.result?.code === code && value.result?.input === value.url ? value.result.url : "";
  const output = script ? result : value.url;
  callbacks.current = { run, send: () => { if (output.trim() && !pending) send(output); } };
  useEffect(() => () => { job.current?.abort(); completions.current?.dispose(); }, []);

  async function run() {
    if (job.current) return;
    const controller = new AbortController();
    job.current = controller;
    setRunning(true);
    setError("");
    change({ result: undefined });
    try {
      const url = await generate(code, value.url, controller.signal);
      if (!controller.signal.aborted) change({ result: { code, input: value.url, url } });
    } catch (error) { if (!controller.signal.aborted) setError(String(error)); }
    finally { if (job.current === controller) job.current = null; setRunning(false); }
  }

  const mount: OnMount = (editor, monaco) => {
    editorRef.current = editor;
    completions.current?.dispose();
    completions.current = monaco.languages.registerCompletionItemProvider("igf-url", {
      triggerCharacters: [":", "/"],
      provideCompletionItems(model: editor.ITextModel, position: Position) {
        if (model !== editor.getModel() || position.lineNumber !== 1) return { suggestions: [] };
        const prefix = model.getLineContent(1).match(/^[\w+.-]*(?::\/{0,2})?/)?.[0] ?? "";
        if (position.column > prefix.length + 1) return { suggestions: [] };
        const range = new monaco.Range(1, 1, 1, prefix.length + 1);
        return { suggestions: protocols.current.map((scheme) => ({
          label: `${scheme}://`, insertText: `${scheme}://`, range,
          kind: monaco.languages.CompletionItemKind.Value,
        })) };
      },
    });
    editor.addAction({ id: "url-run", label: t("urls_generate"), keybindings: [monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter], run: () => editor.getModel()?.getLanguageId() === "javascript" ? callbacks.current.run() : callbacks.current.send() });
  };
  const editorTheme = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches) ? "vs-dark" : "light";

  const backgroundColor = editorTheme === "vs-dark" ? "#1e1e1e" : "#ffffff";

  return <div className="space-y-3">
    <div role="toolbar" aria-label="URL actions" className="flex flex-wrap items-center gap-2">
      <Tabs value={mode} onValueChange={(mode) => { setError(""); change({ mode }); }}>
        <TabsList><TabsTrigger value="url">URL</TabsTrigger><TabsTrigger value="javascript">JavaScript</TabsTrigger></TabsList>
      </Tabs>
      {script && (running ? <Button size="sm" variant="ghost" onClick={() => job.current?.abort()}><Spinner aria-label={t("loading")} />{t("stop")}</Button> : <Button size="sm" variant="secondary" onClick={() => void run()}><Play />{t("urls_generate")}</Button>)}
      <Button size="sm" variant="secondary" disabled={pending || running || !output.trim()} onClick={() => send(output)}>{pending ? <Spinner aria-label={t("loading")} /> : <Send />}{t("send")}</Button>
      <Button size="sm" variant="ghost" onClick={() => { job.current?.abort(); change(script ? { code: undefined, result: undefined } : { url: initial }); setError(""); editorRef.current?.focus(); }}><RotateCcw />{t("reset")}</Button>
      <span className="text-[11px] text-muted-foreground">⌘ / Ctrl + Enter</span>
    </div>
    {script && <div className="truncate font-mono text-xs text-muted-foreground" title={value.url}>url = {JSON.stringify(value.url)}</div>}
    <div className="overflow-hidden rounded-md border px-3" style={{ height: script ? 240 : 176, backgroundColor }}>
      <Editor loading={<Loading className="h-full" />} language={script ? "javascript" : "igf-url"} beforeMount={setup} onMount={mount} theme={editorTheme}
        value={script ? code : value.url} onChange={(text) => { setError(""); change(script ? { code: text ?? "" } : { url: text ?? "" }); }}
        options={{ ...options, ariaLabel: script ? "URL JavaScript" : "URL", lineNumbers: script ? "on" : "off", lineDecorationsWidth: script ? 8 : 0, glyphMargin: false, quickSuggestions: true, tabCompletion: "on" }} />
    </div>
    {script && <>
      <div className="text-xs text-muted-foreground">{t("urls_preview")}</div>
      {error && <p role="alert" className="break-all text-xs text-destructive">{error}</p>}
      <div className="h-28 overflow-hidden rounded-md border px-3" style={{ backgroundColor }}><Editor loading={<Loading className="h-full" />} language="igf-url" beforeMount={setup} theme={editorTheme} value={result} options={{ ...options, ariaLabel: t("urls_preview"), readOnly: true, lineNumbers: "off", lineDecorationsWidth: 0 }} /></div>
    </>}

  </div>;
}
