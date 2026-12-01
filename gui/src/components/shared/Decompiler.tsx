import type { editor as Monaco } from "monaco-editor";
import { Textarea } from "@/components/ui/textarea";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { existing, matches, render } from "@/lib/disasm/comments";
import * as store from "@/lib/disasm/store";
import type { LineComment } from "@/lib/disasm/types";
import { Loading } from "@/components/shared/Loading";
import { useEffect, useMemo, useRef, useState } from "react";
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
  const [edit, setEdit] = useState<LineComment>();
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const [code, setCode] = useState("");
  const rendered = useMemo(() => render(code, comments), [code, comments]);
  const state = useRef({ comments, commentKey, rendered, code });
  state.current = { comments, commentKey, rendered, code };
  const restore = useRef<number | undefined>(undefined);
  useEffect(() => {
    if (restore.current === undefined) return;
    const index = rendered.source.indexOf(restore.current);
    if (index >= 0) editorRef.current?.setPosition({ lineNumber: index + 1, column: 1 });
    restore.current = undefined;
  }, [rendered]);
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
      if (!abort.signal.aborted) { setCode(value); setComments(saved.filter((item) => matches(value, item))); }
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
        const row = editor.getPosition()?.lineNumber;
        const line = row && state.current.rendered.source[row - 1];
        if (line) { setSaveError(""); setEdit(state.current.comments.find((item) => item.line === line) ?? existing(state.current.code, line)); }
      }, "editorTextFocus");
      const click = editor.onMouseDown((event) => {
        if (!event.event.leftButton || !event.target.position || state.current.rendered.annotated[event.target.position.lineNumber - 1]) return;
        const word = editor.getModel()?.getWordAtPosition(event.target.position)?.word;
        const target = word && links.current.resolveSymbol?.(word);
        if (target) { event.event.preventDefault(); links.current.onAddress?.(target); }
      });
      const move = editor.onMouseMove((event) => {
        if (!event.target.position || !event.target.element) return;
        const word = !state.current.rendered.annotated[event.target.position.lineNumber - 1] && editor.getModel()?.getWordAtPosition(event.target.position)?.word;
        event.target.element.style.cursor = word && links.current.resolveSymbol?.(word) ? "pointer" : "";
      });
      editor.onDidDispose(() => { click.dispose(); move.dispose(); });
    }} loading={<Loading className="h-full" />} height="100%" language={engine === "DDC" ? "java" : "c"} theme={theme === "dark" ? "vs-dark" : "light"} value={rendered.text} options={{ readOnly: true, minimap: { enabled: false }, fontSize: 13, scrollBeyondLastLine: false, wordWrap: "on" }} /></div>
    <Dialog open={!!edit} onOpenChangeComplete={(open) => { if (!open) editorRef.current?.focus(); }} onOpenChange={(open) => { if (!open && !saving) setEdit(undefined); }}>
      <DialogContent finalFocus={false} onKeyDown={(event) => event.stopPropagation()}>
        <DialogTitle>Line comment</DialogTitle>
        {edit && <form className="flex flex-col gap-3" onKeyDown={(event) => { if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); event.currentTarget.requestSubmit(); } }} onSubmit={async (event) => {
      event.preventDefault();
      if (!commentKey || saving) return;
      setSaving(true); setSaveError("");
      const next = comments.filter((item) => (item.end ?? item.line) < edit.line || item.line > (edit.end ?? edit.line));
      if (edit.text.trim() || edit.replace) next.push({ ...edit, text: edit.text.trim() ? edit.text.replace(/\r\n|\r/g, "\n") : "" });
      try { await store.write("comments", commentKey, next); restore.current = edit.line; setComments(next); setEdit(undefined); }
      catch (error) { setSaveError(error instanceof Error ? error.message : String(error)); }
      finally { setSaving(false); }
    }}>
      <Textarea autoFocus rows={6} className="font-mono resize-y" aria-label="Line comment" value={edit.text} onChange={(event) => setEdit({ ...edit, text: event.target.value })} />
      <div className="flex justify-end gap-2"><Button type="button" size="sm" variant="ghost" disabled={saving} onClick={() => setEdit(undefined)}>Cancel</Button>
      <Button type="submit" size="sm" disabled={saving}>Save</Button></div>
      {saveError && <p role="alert" className="text-xs text-destructive">{saveError}</p>}
    </form>}
      </DialogContent>
    </Dialog>
  </div>;
}
