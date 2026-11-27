import { Loading } from "@/components/shared/Loading";
import { useState, useEffect, useRef, useMemo } from "react";
import type { editor as MonacoEditor, Position } from "monaco-editor";
import type { OnMount } from "@monaco-editor/react";
import Editor from "@/components/shared/CodeEditor";
import { Plus, X, Loader2 } from "lucide-react";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useSession, Platform } from "@/context/SessionContext";
import { useTheme } from "@/components/providers/ThemeProvider";
import * as signatures from "@/lib/signatures";
import { parse, types, cTypes, type Aliases } from "@/lib/prototype";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";

interface Props {
  open: boolean;
  onOpenChange(open: boolean): void;
  functionName: string;
  modulePath: string | null;
  onConfirm(sig: { args: string[]; returns: string; prototype?: string }): void;
}

function TypeSelect({ value, change, returns = false }: { value: string; change(value: string): void; returns?: boolean }) {
  return <Select value={value} onValueChange={(value) => { if (value) change(value); }}>
    <SelectTrigger className="h-7 w-full font-mono text-xs"><SelectValue /></SelectTrigger>
    <SelectContent>{signatures.types.filter((type) => returns || type !== "void").map((type) => <SelectItem key={type} value={type}>{type === "char *" ? "pointer as UTF-8" : type === "id" ? "pointer as ObjC" : type}</SelectItem>)}</SelectContent>
  </Select>;
}

export function NativeHookDialog({ open, onOpenChange, functionName, modulePath, onConfirm }: Props) {
  const { platform, fruity, droid } = useSession();
  const api = platform === Platform.Droid ? droid : fruity;
  const { theme } = useTheme();
  const [args, setArgs] = useState<string[]>([]);
  const [returns, setReturns] = useState("void");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [template, setTemplate] = useState<signatures.Template | null>(null);
  const [mode, setMode] = useState("parameters");
  const [source, setSource] = useState("");
  const dirty = useRef(false);
  const editor = useRef<Parameters<OnMount>[0] | null>(null);
  const monaco = useRef<Parameters<OnMount>[1] | null>(null);
  const completion = useRef<{ dispose(): void } | null>(null);
  const aliases = useMemo<Aliases>(() => Object.fromEntries(template ? [template.returns, ...template.args]
    .filter((type) => !type.approximate && typeof type.frida === "string")
    .map((type) => [type.c, signatures.display(type)]) : []), [template]);
  const result = useMemo(() => parse(source, aliases, functionName), [source, aliases, functionName]);
  const latest = useRef({ aliases, result, functionName });
  latest.current = { aliases, result, functionName };

  function diagnostics() {
    const model = editor.current?.getModel();
    const api = monaco.current;
    if (!model || !api) return;
    const error = latest.current.result.error;
    const start = model.getPositionAt(error?.start ?? 0), end = model.getPositionAt(error?.end ?? 0);
    api.editor.setModelMarkers(model, "native-prototype", error ? [{
      message: error.message, severity: api.MarkerSeverity.Error,
      startLineNumber: start.lineNumber, startColumn: start.column,
      endLineNumber: end.lineNumber, endColumn: start.lineNumber === end.lineNumber ? Math.max(start.column + 1, end.column) : end.column,
    }] : []);
  }
  useEffect(diagnostics, [result]);
  useEffect(() => () => completion.current?.dispose(), []);

  useEffect(() => {
    if (!open) { completion.current?.dispose(); editor.current = null; monaco.current = null; return; }
    const abort = new AbortController();
    dirty.current = false;
    setArgs([]); setReturns("void"); setTemplate(null); setError(""); setLoading(true);
    setMode("parameters"); setSource(`void ${functionName}(void);`);
    async function load() {
      try {
        const info = await Promise.race([
          api?.info.processInfo().catch(() => undefined) ?? Promise.resolve(undefined),
          new Promise<undefined>((resolve) => setTimeout(resolve, 1500)),
        ]);
        abort.signal.throwIfAborted();
        if (!platform) return;
        const match = await signatures.lookup(platform === Platform.Droid ? "android" : "darwin", functionName, modulePath, info?.arch, abort.signal);
        if (abort.signal.aborted) return;
        setTemplate(match);
        if (match && !dirty.current) {
          setArgs(match.args.map(signatures.display)); setReturns(signatures.display(match.returns));
          setSource(`${match.returns.c} ${functionName}(${[...match.args.map((arg) => arg.c), ...(match.variadic ? ["..."] : [])].join(", ") || "void"});`);
        }
      } catch (error) { if (!abort.signal.aborted) setError(error instanceof Error ? error.message : String(error)); }
      finally { if (!abort.signal.aborted) setLoading(false); }
    }
    void load();
    return () => abort.abort();
  }, [open, platform, api, functionName, modulePath]);

  const mount: OnMount = (instance, api) => {
    editor.current = instance; monaco.current = api;
    completion.current?.dispose();
    completion.current = api.languages.registerCompletionItemProvider("c", {
      provideCompletionItems(model: MonacoEditor.ITextModel, position: Position) {
        if (model !== instance.getModel()) return { suggestions: [] };
        const word = model.getWordUntilPosition(position);
        const range = new api.Range(position.lineNumber, word.startColumn, position.lineNumber, word.endColumn);
        return { suggestions: [
          ...Object.entries({ ...types, ...latest.current.aliases }).map(([label, type]) => ({ label, insertText: label, detail: `Frida: ${type}`, range, kind: api.languages.CompletionItemKind.TypeParameter })),
          ...["const", "volatile", "struct", "union", "enum"].map((label) => ({ label, insertText: label, range, kind: api.languages.CompletionItemKind.Keyword })),
          { label: latest.current.functionName, insertText: latest.current.functionName, range, kind: api.languages.CompletionItemKind.Function },
        ] };
      },
    });
    diagnostics();
  };
  const switchMode = (value: string) => {
    if (value === "parameters" && result.value) {
      setArgs(result.value.args.map((arg) => arg.type)); setReturns(result.value.returns.type);
    }
    setMode(value);
  };
  const manual = (nextArgs: string[], nextReturn: string) => {
    dirty.current = true;
    setArgs(nextArgs); setReturns(nextReturn);
    setSource(`${cTypes[nextReturn] ?? nextReturn} ${functionName}(${nextArgs.map((arg, i) => `${cTypes[arg] ?? arg} arg${i}`).join(", ") || "void"});`);
  };
  const prototype = mode === "prototype";
  const valid = !prototype || !!result.value;
  const current = prototype && result.value ? { args: result.value.args.map((arg) => arg.type), returns: result.value.returns.type } : { args, returns };
  const editorTheme = theme === "dark" || theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches ? "vs-dark" : "light";

  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent className="gap-0 overflow-hidden p-0 sm:max-w-[760px]">
      <DialogHeader className="border-b px-5 py-4">
        <DialogTitle className="break-all pr-6 font-mono text-sm">{functionName}</DialogTitle>
        <DialogDescription className="truncate font-mono text-xs" title={modulePath ?? undefined}>{modulePath ?? "Global export"}</DialogDescription>
      </DialogHeader>
      <div className="flex h-11 items-center gap-3 border-b px-4">
        <Tabs value={mode} onValueChange={switchMode}><TabsList><TabsTrigger value="parameters">Parameters</TabsTrigger><TabsTrigger value="prototype">C prototype</TabsTrigger></TabsList></Tabs>
        <span className="ml-auto flex min-w-0 items-center gap-1.5 truncate text-[11px] text-muted-foreground" title={error || template?.header}>
          {loading ? <><Loader2 className="size-3 animate-spin" />Offline template…</> : error ? "Template unavailable" : template ? `${template.source}${template.nameOnly ? " / name match" : ""}` : "Custom signature"}
        </span>
      </div>
      <div className="min-h-[220px]">
        {prototype ? <div className="h-[220px] border-b" data-testid="prototype-editor"><Editor loading={<Loading className="h-full" />} language="c" value={source} theme={editorTheme} onMount={mount} onChange={(value) => { dirty.current = true; setSource(value ?? ""); }} options={{
          ariaLabel: "C prototype", minimap: { enabled: false }, fontSize: 13, lineNumbers: "on", wordWrap: "on", scrollBeyondLastLine: false,
          automaticLayout: true, padding: { top: 16, bottom: 16 }, folding: false, fixedOverflowWidgets: true, wordBasedSuggestions: "off",
        }} /></div> : <div className="max-h-[360px] overflow-auto px-5 py-3">
          <div className="grid grid-cols-[80px_minmax(0,1fr)_28px] items-center gap-2 border-b pb-3">
            <span className="text-xs text-muted-foreground">Returns</span><TypeSelect value={returns} returns change={(value) => manual(args, value)} /><span />
          </div>
          <div className="flex h-10 items-center justify-between"><span className="text-xs text-muted-foreground">Arguments / {args.length}</span><Button size="xs" variant="ghost" onClick={() => manual([...args, "pointer"], returns)}><Plus className="size-3" />Add argument</Button></div>
          {!args.length && <p className="py-5 text-center text-xs text-muted-foreground">No arguments</p>}
          {args.map((arg, index) => <div key={index} className="grid grid-cols-[80px_minmax(0,1fr)_28px] items-center gap-2 py-1">
            <span className="truncate font-mono text-xs text-muted-foreground" title={template?.args[index]?.c}>{template?.args[index]?.name || `arg${index}`}</span>
            <TypeSelect value={arg} change={(value) => manual(args.map((arg, i) => i === index ? value : arg), returns)} />
            <Button variant="ghost" size="icon-xs" aria-label={`Remove argument ${index}`} onClick={() => manual(args.filter((_, i) => i !== index), returns)}><X className="size-3" /></Button>
          </div>)}
        </div>}
      </div>
      <div className="border-t bg-muted/20 px-5 py-3 text-xs">
        {prototype && result.error ? <p role="alert" className="text-destructive">{result.error.message}</p> : <div className="flex gap-3"><span className="shrink-0 text-muted-foreground">Frida</span><code className="min-w-0 break-words">{current.returns} ({current.args.join(", ") || "void"})</code></div>}
        {prototype && result.value?.variadic && <p className="mt-2 text-muted-foreground">Variadic: only the declared fixed arguments will be logged.</p>}
        {template && (template.returns.approximate || template.args.some((arg) => arg.approximate)) && <p className="mt-2 text-muted-foreground">Template contains approximate types.</p>}
      </div>
      <DialogFooter className="border-t px-5 py-3">
        <Button size="sm" variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
        <Button size="sm" disabled={!valid} onClick={() => { onConfirm({ ...current, prototype: result.value ? source : undefined }); onOpenChange(false); }}>Add Hook</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
