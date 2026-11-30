import { Loading } from "@/components/shared/Loading";
import { useEffect, useRef, useState } from "react";
import type { BeforeMount, OnMount } from "@monaco-editor/react";
import Editor from "@/components/shared/CodeEditor";
import type { editor, languages, Position } from "monaco-editor";
import { useTranslation } from "react-i18next";
import { ArrowUpRight, Play, RotateCcw, Send } from "lucide-react";
import { Spinner } from "@/components/ui/spinner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useTheme } from "@/components/providers/ThemeProvider";
import { generate } from "@/lib/url-payload";

export interface Draft {
  url: string;
  code?: string;
  expression?: string;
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

const template = `const target = new URL(scheme);
const params = new URLSearchParams(target.search);

params.set("message", "hello world");
params.set("data", JSON.stringify({ enabled: true }));
target.search = params.toString();

return target.toString();`;

export function URLBuilder({ value, initial, schemes, pending, change, send, compact = false, expand }: {
  value: Draft;
  initial: string;
  schemes: string[];
  pending: boolean;
  change(patch: Partial<Draft>): void;
  send(url: string): void;
  compact?: boolean;
  expand?: () => void;
}) {
  const { t } = useTranslation();
  const { theme } = useTheme();
  const mode = value.mode ?? "url";
  const script = mode === "javascript";
  const expression = value.expression ?? 'scheme + "?" + new URLSearchParams({ message: "hello world" })';
  const expressionCode = `return (\n${expression}\n);`;
  const code = compact ? expressionCode : value.code ?? (value.expression === undefined ? template : expressionCode);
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
    if (compact && script) {
      editor.addCommand(monaco.KeyCode.Enter, () => {}, "!suggestWidgetVisible");
      editor.addCommand(monaco.KeyMod.Shift | monaco.KeyCode.Enter, () => {});
    }
  };
  const editorTheme = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches) ? "vs-dark" : "light";

  const backgroundColor = editorTheme === "vs-dark" ? "#1e1e1e" : "#ffffff";

  const modes = <Tabs value={mode} onValueChange={(mode) => { setError(""); change({ mode }); }}>
    <TabsList variant={compact ? "default" : "line"}><TabsTrigger value="url">URL</TabsTrigger><TabsTrigger value="javascript">JavaScript</TabsTrigger></TabsList>
  </Tabs>;
  const generateButton = running
    ? <Button size="sm" variant="ghost" onClick={() => job.current?.abort()}><Spinner aria-label={t("loading")} />{t("stop")}</Button>
    : <Button size="sm" variant="secondary" onClick={() => void run()}><Play />{t("urls_generate")}</Button>;
  const input = <Editor loading={<Loading className="h-full" />} language={script ? "javascript" : "igf-url"} beforeMount={setup} onMount={mount} theme={editorTheme}
    value={script ? code : value.url} onChange={(text) => { setError(""); change(script ? { code: text ?? "" } : { url: text ?? "" }); }}
    options={{ ...options, ariaLabel: script ? "URL JavaScript" : "URL", lineNumbers: script ? "on" : "off", lineDecorationsWidth: script ? 8 : 0, glyphMargin: false, quickSuggestions: true, tabCompletion: "on" }} />;
  const preview = <Editor loading={<Loading className="h-full" />} language="igf-url" beforeMount={setup} theme={editorTheme} value={result} options={{ ...options, ariaLabel: t("urls_preview"), readOnly: true, lineNumbers: "off", lineDecorationsWidth: 0 }} />;
  const actions = <div role="toolbar" aria-label="URL actions" className={compact ? "flex flex-wrap items-center gap-2" : "flex h-11 shrink-0 items-center gap-2 border-t px-3"}>
    <Button size="sm" variant="secondary" disabled={pending || running || !output.trim()} onClick={() => send(output)}>{pending ? <Spinner aria-label={t("loading")} /> : <Send />}{t("send")}</Button>
    <Button size="sm" variant="ghost" onClick={() => { job.current?.abort(); change(script ? compact ? { expression: undefined, result: undefined } : { code: undefined, result: undefined } : { url: initial }); setError(""); editorRef.current?.focus(); }}><RotateCcw />{t("reset")}</Button>
    {!compact && !script && <span className="ml-auto text-[11px] text-muted-foreground">⌘ / Ctrl + Enter</span>}
  </div>;

  if (compact) return <div className="space-y-3">
    <div role="toolbar" aria-label="URL editor" className="flex flex-wrap items-center gap-2">
      {modes}
      {expand && <Button size="icon-xs" variant="ghost" className="ml-auto" aria-label={t("urls_expand")} title={t("urls_expand")} onClick={expand}><ArrowUpRight /></Button>}
    </div>
    {script && <div className="truncate font-mono text-xs text-muted-foreground" title={value.url}>scheme = {JSON.stringify(value.url)}</div>}
    {script ? <div className="h-8 overflow-hidden rounded-sm border px-2 focus-within:ring-1 focus-within:ring-ring" style={{ backgroundColor }}>
      <Editor key="expression" loading={null} language="javascript" onMount={mount} theme={editorTheme} value={expression} onChange={(text) => {
        setError(""); change({ expression: (text ?? "").replace(/[\r\n\u2028\u2029]+/g, " ") });
      }} options={{ ...options, ariaLabel: t("urls_expression"), lineNumbers: "off", lineDecorationsWidth: 0, glyphMargin: false, wordWrap: "off", lineHeight: 20, padding: { top: 5, bottom: 5 }, scrollbar: { vertical: "hidden", horizontal: "hidden", handleMouseWheel: false }, quickSuggestions: true, tabCompletion: "on", snippetSuggestions: "none", formatOnPaste: false, formatOnType: false }} />
    </div>
      : <div className="h-[120px] overflow-hidden rounded-sm border" style={{ backgroundColor }}>{input}</div>}
    {script && <>
      <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground"><span>{t("urls_preview")}</span>{generateButton}</div>
      {error && <p role="alert" className="break-all text-xs text-destructive">{error}</p>}
      <Input aria-label={t("urls_preview")} value={result} readOnly className="h-8 font-mono text-xs" />
    </>}
    {actions}
  </div>;

  return <div className="flex h-full min-h-0 min-w-0 flex-col">
    <div role="toolbar" aria-label="URL editor" className="flex h-9 shrink-0 items-center border-b px-1">{modes}</div>
    {script && <label className="flex shrink-0 items-center gap-3 border-b px-3 py-2 text-xs">
      <span className="shrink-0 text-muted-foreground">{t("urls_base")}</span>
      <Input aria-label={t("urls_base")} value={value.url} onChange={(event) => { setError(""); change({ url: event.target.value }); }} onKeyDown={(event) => {
        if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) { event.preventDefault(); void run(); }
      }} className="h-7 min-w-0 flex-1 font-mono text-xs" />
    </label>}
    <div className="min-h-0 flex-1 overflow-hidden">
      {script ? <ResizablePanelGroup orientation="vertical" autoSaveId="url-generator-split">
        <ResizablePanel id="code" defaultSize="65%" minSize="100px"><div className="h-full px-3" style={{ backgroundColor }}>{input}</div></ResizablePanel>
        <ResizableHandle withHandle aria-label={t("urls_preview_resize")} />
        <ResizablePanel id="preview" defaultSize="35%" minSize="120px">
          <div className="flex h-full min-h-0 flex-col">
            <div className="flex h-9 shrink-0 items-center justify-between gap-2 border-b px-3">
              <span className="text-xs text-muted-foreground">{t("urls_preview")}</span>{generateButton}
            </div>
            {error && <p role="alert" className="max-h-20 shrink-0 overflow-auto border-b px-3 py-2 text-xs text-destructive">{error}</p>}
            <div className="min-h-0 flex-1 px-3" style={{ backgroundColor }}>{preview}</div>
          </div>
        </ResizablePanel>
      </ResizablePanelGroup> : <div className="h-full px-3" style={{ backgroundColor }}>{input}</div>}
    </div>
    {actions}
  </div>;
}
