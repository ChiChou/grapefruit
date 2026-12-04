import { useEffect, useState } from "react";
import type { Source } from "@/lib/preview";
export function useUrl(source: Source) {
  const [url, setUrl] = useState("");
  const [error, setError] = useState<Error>();
  useEffect(() => {
    if (source.url) return;
    const controller = new AbortController();
    let value: string | undefined;
    source.read(controller.signal).then((data) => {
      if (controller.signal.aborted) return;
      value = URL.createObjectURL(new Blob([data], { type: /\.svg$/i.test(source.name) ? "image/svg+xml" : "" })); setUrl(value);
    }).catch((reason) => { if (!controller.signal.aborted) setError(reason instanceof Error ? reason : new Error(String(reason))); });
    return () => { controller.abort(); if (value) URL.revokeObjectURL(value); };
  }, [source]);
  return { url: source.url ?? url, error };
}
