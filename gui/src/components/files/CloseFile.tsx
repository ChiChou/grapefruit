import { useEffect, useState } from "react";
import { toast } from "sonner";
import * as store from "@/lib/analysis/store";
import { AlertDialog, AlertDialogContent, AlertDialogTitle, AlertDialogDescription, AlertDialogFooter } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";

type Choice = "save" | "discard" | "cancel";
type Request = { name: string; resolve(choice: Choice): void };
const events = new EventTarget();
let waiting = false;

export async function prepare(id: string, element: HTMLElement | null) {
  const file = await store.file(id);
  const drafts = [...(element?.querySelectorAll<HTMLElement>('[data-hex-dirty="true"]') ?? [])];
  if (!drafts.length && !(file?.saved === false && file.edited)) return true;
  if (waiting) return false;
  waiting = true;
  try {
    const choice = await new Promise<Choice>((resolve) => events.dispatchEvent(new CustomEvent("close", { detail: { name: file?.name ?? "file", resolve } })));
    if (choice === "cancel") return false;
    if (choice === "save") {
      const tasks: Promise<boolean>[] = [];
      for (const draft of drafts) draft.dispatchEvent(new CustomEvent("hex:commit", { detail: tasks }));
      if (tasks.length !== drafts.length || (await Promise.all(tasks)).some((ok) => !ok)) return false;
      await store.keep(id);
    } else for (const draft of drafts) draft.dispatchEvent(new Event("hex:discard"));
    return true;
  } catch (error) { toast.error(String(error)); return false; }
  finally { waiting = false; }
}

export function CloseFile() {
  const [request, setRequest] = useState<Request>();
  useEffect(() => {
    const listener = (event: Event) => setRequest((event as CustomEvent<Request>).detail);
    events.addEventListener("close", listener);
    return () => events.removeEventListener("close", listener);
  }, []);
  const choose = (choice: Choice) => { request?.resolve(choice); setRequest(undefined); };
  return <AlertDialog open={!!request} onOpenChange={(open) => { if (!open) choose("cancel"); }}>
    <AlertDialogContent><AlertDialogTitle>Save changes to {request?.name}?</AlertDialogTitle>
      <AlertDialogDescription>Save this file to Binaries to keep your byte edits, or discard them and close.</AlertDialogDescription>
      <AlertDialogFooter><Button variant="ghost" onClick={() => choose("cancel")}>Cancel</Button><Button variant="outline" onClick={() => choose("discard")}>Discard</Button><Button onClick={() => choose("save")}>Save to Binaries</Button></AlertDialogFooter>
    </AlertDialogContent>
  </AlertDialog>;
}
