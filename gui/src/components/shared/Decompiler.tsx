import type { editor as Monaco } from "monaco-editor";
import { Input } from "@/components/ui/input";
import * as store from "@/lib/disasm/store";
import type { LineComment } from "@/lib/disasm/types";
import { Loading } from "@/components/shared/Loading";
import { useEffect, useRef, useState } from "react";
import { AlertCircle, Loader2 } from "lucide-react";
import Editor from "@/components/shared/CodeEditor";
import { useTheme } from "@/components/providers/ThemeProvider";
import { Button } from "@/components/ui/button";

export function Decompiler({ load, engine = "Kuna", resolveSymbol, onAddress, commentKey }: { load: (signal: AbortSignal) => Promise<string>; engine?: "Kuna" | "DDC"; resolveSymbol?: (name: string) => string | undefined; onAddress?: (address: string) => void; commentKey?: string }) {
  const links = useRef({ resolveSymbol, onAddress });
  links.current = { resolveSymbol, onAddress };
  const { theme } = useTheme();
  const editorRef = useRef<Monaco.IStandaloneCodeEditor | null>(null);
  const [comments, setComments] = useState<LineComment[]>([]);
  const [edit, setEdit] = useState<{ line: number; text: string }>();
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const state = useRef({ comments, commentKey });
  state.current = { comments, commentKey };
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const abort = new AbortController();
    setLoading(true);
    setCode(""); setComments([]); setEdit(undefined); setSaveError("");
    setError("");
    load(abort.signal).then(async (value) => {
      const saved = commentKey ? await store.read<LineComment[]>("comments", commentKey) ?? [] : [];
      if (!abort.signal.aborted) { setCode(value); setComments(saved.filter((item) => value.split("\n")[item.line - 1] === item.source)); }
    }).catch((error: unknown) => {
      if (!abort.signal.aborted) setError(error instanceof Error ? error.message : String(error));
    }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [load, attempt, commentKey]);
  if (loading) return <div className="flex h-full items-center justify-center text-muted-foreground"><Loader2 className="mr-2 h-4 w-4 animate-spin" />Decompiling with {engine}…</div>;
  if (error) return <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center"><AlertCircle className="h-6 w-6 text-destructive" /><p className="text-sm break-all">{error}</p><Button variant="outline" onClick={() => setAttempt((n) => n + 1)}>Retry</Button></div>;
  return <div className="flex h-full flex-col">
    <div className="min-h-0 flex-1"><Editor onMount={(editor, monaco) => {
      editorRef.current = editor;
      if (state.current.commentKey) editor.addCommand(monaco.KeyCode.Slash, () => {
        if (!state.current.commentKey) return;
        const line = editor.getPosition()?.lineNumber;
        if (line) { setSaveError(""); setEdit({ line, text: state.current.comments.find((item) => item.line === line)?.text ?? "" }); }
      }, "editorTextFocus");
      const click = editor.onMouseDown((event) => {
        if (!event.event.leftButton || !event.target.position) return;
        const word = editor.getModel()?.getWordAtPosition(event.target.position)?.word;
        const target = word && links.current.resolveSymbol?.(word);
        if (target) { event.event.preventDefault(); links.current.onAddress?.(target); }
      });
      const move = editor.onMouseMove((event) => {
        if (!event.target.position || !event.target.element) return;
        const word = editor.getModel()?.getWordAtPosition(event.target.position)?.word;
        event.target.element.style.cursor = word && links.current.resolveSymbol?.(word) ? "pointer" : "";
      });
      editor.onDidDispose(() => { click.dispose(); move.dispose(); });
    }} loading={<Loading className="h-full" />} height="100%" language={engine === "DDC" ? "java" : "c"} theme={theme === "dark" ? "vs-dark" : "light"} value={code.split("\n").map((line, i) => { const note = comments.find((item) => item.line === i + 1); return note ? `${line} // ${note.text}` : line; }).join("\n")} options={{ readOnly: true, minimap: { enabled: false }, fontSize: 13, scrollBeyondLastLine: false, wordWrap: "on" }} /></div>
    {edit && <form className="flex shrink-0 items-center gap-2 border-t p-2" onKeyDown={(event) => { event.stopPropagation(); if (event.key === "Escape") { event.preventDefault(); setEdit(undefined); editorRef.current?.focus(); } }} onSubmit={async (event) => {
      event.preventDefault();
      if (!commentKey || saving) return;
      setSaving(true); setSaveError("");
      const next = comments.filter((item) => item.line !== edit.line);
      if (edit.text.trim()) next.push({ line: edit.line, source: code.split("\n")[edit.line - 1], text: edit.text.replace(/[\r\n]+/g, " ") });
      try { await store.write("comments", commentKey, next); setComments(next); setEdit(undefined); editorRef.current?.focus(); }
      catch (error) { setSaveError(error instanceof Error ? error.message : String(error)); }
      finally { setSaving(false); }
    }}>
      <Input autoFocus aria-label="Line comment" value={edit.text} onChange={(event) => setEdit({ ...edit, text: event.target.value })} />
      <Button type="submit" size="sm" disabled={saving}>Save</Button>
      <Button type="button" size="sm" variant="ghost" onClick={() => { setEdit(undefined); editorRef.current?.focus(); }}>Cancel</Button>
      {saveError && <p role="alert" className="text-xs text-destructive">{saveError}</p>}
    </form>}
  </div>;
}
