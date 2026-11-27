import { lazy, Suspense } from "react";
import type { EditorProps } from "@monaco-editor/react";

const Editor = lazy(() => import("./LocalEditor"));

export default function CodeEditor(props: EditorProps) {
  return (
    <Suspense fallback={props.loading ?? null}>
      <Editor {...props} />
    </Suspense>
  );
}
