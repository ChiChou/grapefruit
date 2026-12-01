import { useId, useLayoutEffect, useRef, useState } from "react";
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { jump } from "@/lib/disasm/jump";

export function JumpLocation({ label, address, start, end, alignment, open, onOpen, onJump }: {
  label: string; address: string; start: bigint; end: bigint; alignment: number;
  open: boolean; onOpen(open: boolean): void; onJump(address: string): Promise<void>;
}) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [value, setValue] = useState(address);
  const [base, setBase] = useState(address);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useLayoutEffect(() => { if (open) { setBase(address); setValue(address); setError(""); } }, [open, address]);
  useLayoutEffect(() => { if (open && value === address) input.current?.select(); }, [open, value, address]);
  return <Popover open={open} onOpenChange={onOpen}>
    <PopoverTrigger aria-label="Current location" title="Jump to address (G)" className="font-mono text-xs truncate ml-2 hover:underline cursor-pointer">{label}</PopoverTrigger>
    <PopoverContent align="start" className="w-72 p-2 gap-0" onKeyDown={(event) => event.stopPropagation()}>
      <PopoverTitle className="sr-only">Jump to address</PopoverTitle>
      <form className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2" onSubmit={async (event) => {
        event.preventDefault();
        if (busy) return;
        setError(""); setBusy(true);
        try { await onJump(jump(value, base, start, end, alignment)); onOpen(false); }
        catch (error) { setError(error instanceof Error ? error.message : String(error)); }
        finally { setBusy(false); }
      }}>
        <Input ref={input} autoFocus onFocus={(event) => event.currentTarget.select()} className="font-mono text-xs" aria-label="Address or hex offset" aria-invalid={!!error} aria-describedby={error ? id : undefined} value={value} onChange={(event) => { setValue(event.target.value); setError(""); }} autoComplete="off" spellCheck={false} />
        <Button type="submit" size="sm" disabled={busy}>Go</Button>
        {error && <p id={id} role="alert" className="col-span-2 text-xs text-destructive">{error}</p>}
      </form>
    </PopoverContent>
  </Popover>;
}
