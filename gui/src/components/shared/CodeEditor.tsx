import { lazy, Suspense } from "react";
import type { EditorProps } from "@monaco-editor/react";

import type { JavaScriptConfig } from "@/lib/javascript";

export type CodeEditorProps = EditorProps & { javascript?: JavaScriptConfig };

const Editor = lazy(() => import("./LocalEditor"));

export default function CodeEditor(props: CodeEditorProps) {
  return (
    <Suspense fallback={props.loading ?? null}>
      <Editor {...props} />
    </Suspense>
  );
}
