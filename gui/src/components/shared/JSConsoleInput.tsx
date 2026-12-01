import { useEffect, useImperativeHandle, useMemo, useRef, type ReactNode, type Ref } from "react";
import type { OnMount } from "@monaco-editor/react";
import Editor from "@/components/shared/CodeEditor";
import { useTheme } from "@/components/providers/ThemeProvider";
import type { JavaScriptConfig } from "@/lib/javascript";

const keywords = new Set(["async", "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else", "export", "extends", "finally", "for", "function", "if", "import", "in", "instanceof", "let", "new", "of", "return", "static", "super", "switch", "throw", "try", "typeof", "var", "void", "while", "with", "yield"]);
const literals = new Set(["false", "null", "this", "true", "undefined"]);
const token = /(\/\*[\s\S]*?\*\/|\/\/[^\n]*|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:0[xX][\da-fA-F]+|0[bB][01]+|0[oO][0-7]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)n?\b|[A-Za-z_$][\w$]*)/g;

export function JSSyntax({ code }: { code: string }) {
  const nodes: ReactNode[] = [];
  let start = 0;
  for (const match of code.matchAll(token)) {
    const index = match.index;
    if (index > start) nodes.push(code.slice(start, index));
    const value = match[0];
    const color = value.startsWith("//") || value.startsWith("/*") ? "text-muted-foreground" : value[0] === '"' || value[0] === "'" || value[0] === "`" ? "text-emerald-700 dark:text-emerald-400" : /^\d|^0[xXbBoO]/.test(value) ? "text-blue-700 dark:text-blue-300" : keywords.has(value) ? "text-fuchsia-700 dark:text-fuchsia-300" : literals.has(value) ? "text-blue-700 dark:text-blue-300" : "text-foreground";
    nodes.push(<span className={color} key={`${index}:${value}`}>{value}</span>);
    start = index + value.length;
  }
  if (start < code.length) nodes.push(code.slice(start));
  return <>{nodes}</>;
}

interface InputProps {
  ariaLabel: string;
  libs?: Record<string, string>;
  globals?: string[];
  ref?: Ref<{ focus(): void }>;
  autoFocus?: boolean;
  disabled: boolean;
  history(direction: -1 | 1, source: string): void;
  placeholder: string;
  run(source: string): void;
  clear(): void;
  setValue(value: string): void;
  value: string;
}

export function JSConsoleInput({ ariaLabel, disabled, history, placeholder, run, clear, setValue, value, libs, globals, ref, autoFocus }: InputProps) {
  const { theme } = useTheme();
  const editor = useRef<Parameters<OnMount>[0] | null>(null);
  const last = useRef(value);
  const callbacks = useRef({ disabled, history, run, clear, setValue });
  callbacks.current = { disabled, history, run, clear, setValue };
  useImperativeHandle(ref, () => ({ focus() { editor.current?.focus(); } }), []);
  const javascript = useMemo<JavaScriptConfig>(() => ({
    libs, globals,
    diagnostics: { noSemanticValidation: true, noSuggestionDiagnostics: true },
  }), [libs, globals]);
  useEffect(() => {
    if (value === last.current) return;
    last.current = value;
    const frame = requestAnimationFrame(() => {
      const model = editor.current?.getModel();
      if (model) {
        const end = model.getFullModelRange().getEndPosition();
        editor.current?.setPosition(end);
        editor.current?.revealPosition(end);
      }
    });
    return () => cancelAnimationFrame(frame);
  }, [value]);
  const mount: OnMount = (view, monaco) => {
    editor.current = view;
    const execute = () => {
      if (callbacks.current.disabled) return;
      view.trigger("repl", "hideSuggestWidget", {});
      callbacks.current.run(view.getValue().replace(/[\r\n\u2028\u2029]+/g, " "));
    };
    view.addCommand(monaco.KeyCode.Enter, execute, "!isComposing");
    view.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, execute, "!isComposing");
    view.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyK, () => {
      if (!callbacks.current.disabled) callbacks.current.clear();
    }, "!isComposing");
    view.addCommand(monaco.KeyMod.Shift | monaco.KeyCode.Enter, () => {}, "!isComposing");
    for (const [key, direction] of [[monaco.KeyCode.UpArrow, -1], [monaco.KeyCode.DownArrow, 1]] as const) {
      view.addCommand(key, () => {
        if (!callbacks.current.disabled) callbacks.current.history(direction, view.getValue());
      }, "!suggestWidgetVisible && !isComposing");
    }
    if (autoFocus) view.focus();
    view.onDidDispose(() => { if (editor.current === view) editor.current = null; });
  };
  const change = (text: string | undefined) => {
    const source = text ?? "";
    if (/[\r\n\u2028\u2029]/.test(source)) {
      const model = editor.current?.getModel();
      // Let Monaco finish the paste before normalizing its model.
      requestAnimationFrame(() => {
        if (!model || model.isDisposed() || editor.current?.getModel() !== model) return;
        const source = model.getValue();
        const next = source.replace(/[\r\n\u2028\u2029]+/g, " ");
        if (next !== source) editor.current.executeEdits("single-line", [{ range: model.getFullModelRange(), text: next }]);
      });
      return;
    }
    last.current = source;
    callbacks.current.setValue(source);
  };
  const dark = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  return <div className="flex h-9 min-w-0 shrink-0 items-center border-t px-2" style={{ backgroundColor: dark ? "#1e1e1e" : "#ffffff" }}>
    <span aria-hidden="true" className="w-5 shrink-0 text-base leading-none text-blue-600 dark:text-blue-400">›</span>
    <div className="h-8 min-w-0 flex-1">
      <Editor loading={null} language="javascript" javascript={javascript} onMount={mount} onChange={change} value={value.replace(/[\r\n\u2028\u2029]+/g, " ")} theme={dark ? "vs-dark" : "light"} options={{
        ariaLabel, placeholder, readOnly: disabled, domReadOnly: disabled, fontSize: 12, lineHeight: 20,
        padding: { top: 6, bottom: 6 }, minimap: { enabled: false }, lineNumbers: "off", glyphMargin: false,
        lineDecorationsWidth: 0, folding: false, overviewRulerLanes: 0, renderLineHighlight: "none",
        scrollBeyondLastLine: false, automaticLayout: true, wordWrap: "off", fixedOverflowWidgets: true,
        scrollbar: { vertical: "hidden", horizontal: "hidden", handleMouseWheel: false },
        quickSuggestions: true, quickSuggestionsDelay: 80, suggestOnTriggerCharacters: true,
        acceptSuggestionOnEnter: "off", tabCompletion: "on", snippetSuggestions: "none",
        wordBasedSuggestions: "off", formatOnPaste: false, formatOnType: false,
        autoIndent: "none", autoClosingBrackets: "never", autoClosingQuotes: "never", autoSurround: "never",
      }} />
    </div>
  </div>;
}

