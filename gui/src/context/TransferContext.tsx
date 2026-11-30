import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from "react";
import { useLocation } from "react-router";
import { toast } from "sonner";
import { Router } from "@/lib/commands";
import { useSession } from "./SessionContext";
import { useRepl } from "./useRepl";

const Context = createContext<Router | null>(null);

export function TransferProvider({ workspace, children }: { workspace: string; children: ReactNode }) {
  const { appendCode } = useRepl();
  const router = useMemo(() => {
    const value = new Router(workspace);
    value.register("scratchpad.append", ({ payload }) => {
      appendCode(payload.code);
      return { status: "staged", destination: "scratchpad" };
    });
    return value;
  }, [workspace, appendCode]);
  useEffect(() => { router.start(); return () => router.stop(); }, [router]);
  return <Context.Provider value={router}>{children}</Context.Provider>;
}

export function useTransfer(view: string) {
  const router = useContext(Context);
  const { pathname, search } = useLocation();
  const { pid } = useSession();
  const appendCode = useCallback((code: string) => {
    if (!router) { toast.error("No workspace is available for this transfer."); return; }
    void router.send({ id: crypto.randomUUID(), type: "scratchpad.append", source: { workspace: router.workspace, view: `${view}: ${pathname}${search}`, capturedAt: Date.now(), pid }, payload: { code, language: "javascript" } }).then((result) => {
      if (result.status === "rejected") toast.error(result.reason);
    });
  }, [router, view, pathname, search, pid]);
  return { appendCode };
}
