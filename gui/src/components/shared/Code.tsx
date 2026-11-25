import { useMemo } from "react";
import { highlight, type Language } from "@/lib/syntax/highlight";

export function Code({ text, language }: { text: string; language: Language }) {
  const html = useMemo(() => highlight(text, language), [text, language]);
  return <pre className="syntax whitespace-pre p-4 font-mono text-xs leading-5" data-language={language}><code dangerouslySetInnerHTML={{ __html: html }} /></pre>;
}
