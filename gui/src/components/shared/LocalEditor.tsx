import Editor from "@monaco-editor/react";
import { useEffect, useState } from "react";
import "@/lib/monaco";
import { javascript } from "@/lib/javascript-service";
import type { CodeEditorProps } from "./CodeEditor";

function JavaScriptEditor({ javascript: config, ...props }: CodeEditorProps) {
  const [service, setService] = useState<ReturnType<typeof javascript>>();
  useEffect(() => {
    const next = javascript(config);
    setService(next);
    return () => next.dispose();
  }, [config]);
  if (!service) return props.loading ?? null;
  return <Editor {...props} language={service.id} defaultLanguage={service.id} />;
}

export default function LocalEditor(props: CodeEditorProps) {
  if ((props.language ?? props.defaultLanguage) === "javascript") return <JavaScriptEditor {...props} />;
  const { javascript: _config, ...rest } = props;
  return <Editor {...rest} />;
}
