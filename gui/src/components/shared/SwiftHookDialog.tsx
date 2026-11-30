import { useEffect, useState } from "react";
import { Plus, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

import type {
  SwiftABIType,
  SwiftHookPrototype,
  SwiftMethod,
} from "@agent/fruity/modules/swift";

const types: SwiftABIType[] = [
  "pointer",
  "int",
  "uint",
  "int8",
  "uint8",
  "int16",
  "uint16",
  "int32",
  "uint32",
  "int64",
  "uint64",
  "bool",
];

function TypeSelect({ value, returns, change }: {
  value: SwiftABIType | "void" | "";
  returns?: boolean;
  change(value: SwiftABIType | "void"): void;
}) {
  return <Select value={value || null} onValueChange={(next) => next && change(next as SwiftABIType | "void")}>
    <SelectTrigger className="h-7 w-full font-mono text-xs"><SelectValue placeholder="Select ABI type" /></SelectTrigger>
    <SelectContent>
      {returns && <SelectItem value="void">void</SelectItem>}
      {types.map((type) => <SelectItem key={type} value={type}>{type}</SelectItem>)}
    </SelectContent>
  </Select>;
}

export function SwiftHookDialog({ method, open, onOpenChange, confirm }: {
  method: SwiftMethod | null;
  open: boolean;
  onOpenChange(open: boolean): void;
  confirm(prototype: SwiftHookPrototype): void;
}) {
  const [args, setArgs] = useState<(SwiftABIType | "")[]>([]);
  const [returns, setReturns] = useState<SwiftABIType | "void" | "">("");

  useEffect(() => {
    if (!open || !method) return;
    setArgs(method.prototype?.args ?? []);
    setReturns(method.prototype?.returns ?? "");
  }, [method, open]);

  const valid = !!returns && args.every(Boolean);
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent className="gap-0 overflow-hidden p-0 sm:max-w-[680px]">
      <DialogHeader className="border-b px-5 py-4">
        <DialogTitle className="break-all pr-7 font-mono text-sm">{method?.name}</DialogTitle>
        <DialogDescription className="font-mono text-xs">{method?.address}</DialogDescription>
      </DialogHeader>
      <div className="max-h-[420px] overflow-auto px-5 py-3">
        <div className="grid grid-cols-[90px_minmax(0,1fr)_28px] items-center gap-2 border-b pb-3">
          <span className="text-xs text-muted-foreground">Returns</span>
          <TypeSelect value={returns} returns change={setReturns} />
          <span />
        </div>
        <div className="flex h-10 items-center justify-between">
          <span className="text-xs text-muted-foreground">Parameters / {args.length}</span>
          <Button size="xs" variant="ghost" onClick={() => setArgs([...args, ""])}><Plus />Add parameter</Button>
        </div>
        {!args.length && <p className="py-5 text-center text-xs text-muted-foreground">No explicit parameters</p>}
        {args.map((arg, index) => <div key={index} className="grid grid-cols-[90px_minmax(0,1fr)_28px] items-center gap-2 py-1">
          <span className="font-mono text-xs text-muted-foreground">arg{index}</span>
          <TypeSelect value={arg} change={(value) => setArgs(args.map((current, position) => position === index ? value as SwiftABIType : current))} />
          <Button variant="ghost" size="icon-xs" aria-label={`Remove parameter ${index}`} onClick={() => setArgs(args.filter((_, position) => position !== index))}><X /></Button>
        </div>)}
      </div>
      <div className="border-t bg-muted/20 px-5 py-3 text-xs text-muted-foreground">
        {method?.prototype ? "Filled from the complete demangled scalar signature. Review before hooking." : "No complete supported signature was found. Every ABI type must be set manually."}
      </div>
      <DialogFooter className="border-t px-5 py-3">
        <Button size="sm" variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
        <Button size="sm" disabled={!valid} onClick={() => {
          if (!returns || !args.every(Boolean)) return;
          confirm({ args: args as SwiftABIType[], returns });
          onOpenChange(false);
        }}>Add hook</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
