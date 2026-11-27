import { Loading } from "@/components/shared/Loading";
import { useState, useCallback, useRef, useEffect } from "react";
import { useTranslation } from "react-i18next";
import {
  Download,
  Copy,
  Check,
  Play,
  Save,
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import type { BeforeMount, OnMount } from "@monaco-editor/react";
import Editor from "@/components/shared/CodeEditor";

import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { useTheme } from "@/components/providers/ThemeProvider";
import { useRepl } from "@/context/useRepl";

async function loadFridaTypes(): Promise<Record<string, string>> {
  const res = await fetch("/api/d.ts/pack");
  if (!res.ok) throw new Error("Failed to load TypeScript definitions");
  return res.json();
}

export function CodeScratchPadTab() {
  const { t } = useTranslation();
  const { theme } = useTheme();
  const { content, setContent, run, save, dirty, focusRequest } = useRepl();
  const [copied, setCopied] = useState(false);
  const { data: dts, isPending } = useQuery({
    queryKey: ["typescript"],
    queryFn: loadFridaTypes,
    retry: false,
  });

  const handleRun = useCallback(() => {
    if (!content.trim()) return;
    save();
    run(content);
  }, [content, run, save]);

  const handleChange = useCallback(
    (value: string | undefined) => {
      if (value !== undefined) setContent(value);
    },
    [setContent],
  );

  const saveRef = useRef(save);
  saveRef.current = save;

  const handleBeforeMount = useCallback<BeforeMount>(
    (monaco) => {
      const jsDefaults = monaco.languages.typescript.javascriptDefaults;
      jsDefaults.setCompilerOptions({
        ...jsDefaults.getCompilerOptions(),
        target: monaco.languages.typescript.ScriptTarget.ESNext,
        lib: ["esnext"],
        allowJs: true,
        checkJs: false,
      });

      if (dts) {
        for (const [name, source] of Object.entries(dts)) {
          jsDefaults.addExtraLib(source, name);
        }
      }
    },
    [dts],
  );

  const host = useRef<HTMLDivElement>(null);
  const editorRef = useRef<Parameters<OnMount>[0] | null>(null);
  const requested = useRef(focusRequest);
  requested.current = focusRequest;
  const focused = useRef(0);
  const focusEditor = useCallback(() => {
    const editor = editorRef.current;
    if (!editor || requested.current === focused.current || !host.current?.getBoundingClientRect().height) return;
    const model = editor.getModel();
    if (!model) return;
    editor.layout();
    const position = model.getFullModelRange().getEndPosition();
    editor.setPosition(position);
    editor.revealPositionInCenterIfOutsideViewport(position);
    editor.focus();
    focused.current = requested.current;
  }, []);
  useEffect(() => {
    const frame = requestAnimationFrame(focusEditor);
    return () => cancelAnimationFrame(frame);
  }, [focusRequest, content, focusEditor]);
  useEffect(() => {
    const observer = new ResizeObserver(focusEditor);
    if (host.current) observer.observe(host.current);
    return () => observer.disconnect();
  }, [focusEditor]);

  const monacoRef = useRef<Parameters<OnMount>[1] | null>(null);

  const handleEditorMount = useCallback<OnMount>((editor, monaco) => {
    monacoRef.current = monaco;
    editorRef.current = editor;
    requestAnimationFrame(focusEditor);

    editor.addAction({
      id: "save",
      label: "Save",
      keybindings: [monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS],
      run: () => saveRef.current(),
    });
  }, [focusEditor]);

  const handleDownload = useCallback(() => {
    const blob = new Blob([content], { type: "text/javascript" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "script.js";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, [content]);

  const handleCopy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (err) {
      console.error("Failed to copy:", err);
    }
  }, [content]);

  return (
    <div ref={host} className="flex h-full min-h-0">
      <div role="toolbar" aria-label="Scratch Pad actions" aria-orientation="vertical" className="flex w-10 shrink-0 flex-col items-center gap-1 border-r bg-muted/20 py-1">
        <Button variant="ghost" size="icon-sm" onClick={handleRun} disabled={!content.trim()} aria-label="Run script in Frida Console" title="Run script in Frida Console"><Play /></Button>
        <Button variant="ghost" size="icon-sm" onClick={save} disabled={!dirty} aria-label="Save script" title="Save script"><Save /></Button>
        <span aria-hidden="true" className="my-0.5 w-5 border-t" />
        <Button variant="ghost" size="icon-sm" onClick={handleCopy} aria-label={copied ? "Copied script" : "Copy script"} title={copied ? "Copied" : "Copy script"}>{copied ? <Check className="text-green-500" /> : <Copy />}</Button>
        <Button variant="ghost" size="icon-sm" onClick={handleDownload} aria-label="Download script" title="Download script"><Download /></Button>
      </div>
      <div className="min-w-0 flex-1">
        {isPending ? (
          <div className="flex h-full items-center justify-center gap-2 text-muted-foreground"><Spinner className="size-5" /><span>{t("loading")}...</span></div>
        ) : (
          <Editor loading={<Loading className="h-full" />} height="100%" language="javascript" value={content} onChange={handleChange} beforeMount={handleBeforeMount} onMount={handleEditorMount} theme={theme === "dark" ? "vs-dark" : "light"} options={{ ariaLabel: "Code scratch pad", minimap: { enabled: false }, scrollBeyondLastLine: false, wordWrap: "on", fontSize: 13, lineNumbers: "on", folding: true, automaticLayout: true, tabSize: 2, insertSpaces: true, formatOnPaste: true }} />
        )}
      </div>
    </div>
  );
}
