import React, { useState, useCallback, useRef } from "react";
import { ReplContext } from "./useRepl";

const STORAGE_KEY = "igf:repl:content";

export function ReplProvider({ children }: { children: React.ReactNode }) {
  const [content, setContentState] = useState(
    () => localStorage.getItem(STORAGE_KEY) ?? "",
  );
  const [dirty, setDirty] = useState(false);
  const [focusRequest, setFocusRequest] = useState(0);
  const [runRequest, setRunRequest] = useState<{ id: number; code: string }>();
  const runId = useRef(0);

  const setContent = useCallback((value: string) => {
    setContentState(value);
    setDirty(true);
  }, []);

  const save = useCallback(() => {
    setContentState((cur) => {
      localStorage.setItem(STORAGE_KEY, cur);
      return cur;
    });
    setDirty(false);
  }, []);

  const appendCode = useCallback((code: string) => {
    setContentState((prev) => {
      const separator = prev.length > 0 && !prev.endsWith("\n") ? "\n\n" : "";
      const next = prev + separator + code;
      return next;
    });
    setDirty(true);
    setFocusRequest((value) => value + 1);
    window.dispatchEvent(new CustomEvent("repl:content-added"));
  }, []);

  const run = useCallback((code: string) => {
    if (!code.trim()) return;
    setRunRequest({ id: ++runId.current, code });
  }, []);

  const consumeRun = useCallback((id: number) => {
    setRunRequest((request) => request?.id === id ? undefined : request);
  }, []);

  return (
    <ReplContext.Provider value={{ content, setContent, appendCode, run, consumeRun, save, dirty, focusRequest, runRequest }}>
      {children}
    </ReplContext.Provider>
  );
}
