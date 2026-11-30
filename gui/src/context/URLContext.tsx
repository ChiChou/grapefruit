import { createContext, useContext, useRef, useState, type Dispatch, type ReactNode, type SetStateAction } from "react";
import type { Draft } from "@/components/shared/URLBuilder";

interface Record {
  draft: Draft;
  attempts: { url: string; error?: string }[];
  pending: boolean;
}

const Context = createContext<{
  records: Map<string, Record>;
  setRecords: Dispatch<SetStateAction<Map<string, Record>>>;
  sending: Set<string>;
} | null>(null);

export function URLProvider({ children }: { children: ReactNode }) {
  const [records, setRecords] = useState(new Map<string, Record>());
  const sending = useRef(new Set<string>());
  return <Context.Provider value={{ records, setRecords, sending: sending.current }}>{children}</Context.Provider>;
}

export function useURLDraft(id: string, initial: string) {
  const context = useContext(Context);
  if (!context) throw new Error("URL editor requires URLProvider");
  const { records, setRecords, sending } = context;
  const empty: Record = { draft: { url: initial }, attempts: [], pending: false };
  const state = records.get(id) ?? empty;
  function update(change: (record: Record) => Record) {
    setRecords((old) => new Map(old).set(id, change(old.get(id) ?? empty)));
  }
  return {
    ...state,
    edit: (patch: Partial<Draft>) => update((old) => ({ ...old, draft: { ...old.draft, ...patch } })),
    clear: () => update((old) => ({ ...old, attempts: [] })),
    async submit(url: string, send: (url: string) => Promise<unknown>) {
      const value = url.trim();
      if (sending.has(id) || !value) return;
      sending.add(id);
      update((old) => ({ ...old, pending: true }));
      let failure: string | undefined;
      try { await send(value); }
      catch (error) { failure = String(error); }
      finally {
        sending.delete(id);
        update((old) => ({ ...old, pending: false, attempts: [{ url: value, error: failure }, ...old.attempts].slice(0, 30) }));
      }
    },
  };
}
