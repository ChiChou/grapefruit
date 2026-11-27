import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Check, Copy, KeyRound, Loader2, PlugZap, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";

interface Status {
  running: boolean;
  port: number;
  tokenConfigured: boolean;
  url: string;
}

const trigger = "flex h-7 items-center gap-1.5 rounded px-2 text-xs text-muted-foreground outline-none hover:bg-accent hover:text-foreground focus-visible:ring-1 focus-visible:ring-ring data-popup-open:bg-accent";

async function request(path: string, init?: RequestInit): Promise<Status> {
  const response = await fetch(`/api/mcp/${path}`, init);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? `MCP request failed with HTTP ${response.status}`);
  return data;
}

function token() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function McpControl() {
  const [open, setOpen] = useState(false);
  const [port, setPort] = useState("31339");
  const [accessToken, setAccessToken] = useState("");
  const [savedToken, setSavedToken] = useState(false);
  const status = useQuery({
    queryKey: ["mcp-status"],
    queryFn: () => request("status"),
    enabled: open,
    refetchInterval: (query) => query.state.data?.running ? 3000 : false,
  });
  useEffect(() => {
    if (status.data) setPort(String(status.data.port));
  }, [status.data]);
  const config = useMutation({
    mutationFn: () => request("config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ port: Number(port), ...(accessToken ? { token: accessToken } : {}) }),
    }),
    onSuccess: (value) => {
      status.refetch();
      setSavedToken(!!accessToken);
      toast.success("MCP configuration saved");
      return value;
    },
  });
  const control = useMutation({
    mutationFn: (action: "start" | "stop") => request(action, { method: "POST" }),
    onSuccess: () => status.refetch(),
  });
  const busy = config.isPending || control.isPending;
  const error = status.error ?? config.error ?? control.error;
  const copy = async (value: string, label: string) => {
    await navigator.clipboard.writeText(value);
    toast.success(`${label} copied`);
  };
  return (
    <Popover open={open} onOpenChange={(value) => {
      setOpen(value);
      if (!value) { setAccessToken(""); setSavedToken(false); config.reset(); control.reset(); }
    }}>
      <PopoverTrigger className={trigger} aria-label="MCP server" title="MCP server">
        <PlugZap className={`size-3.5 ${status.data?.running ? "text-emerald-500" : ""}`} />
        <span>MCP</span>
        <span className={`size-1.5 rounded-full ${status.data?.running ? "bg-emerald-500" : "bg-muted-foreground/40"}`} />
      </PopoverTrigger>
      <PopoverContent align="end" className="w-[min(430px,90vw)] gap-4">
        <div className="flex items-center gap-2">
          <PopoverTitle className="text-sm">Agent access</PopoverTitle>
          <span className={`rounded px-1.5 py-0.5 text-[10px] ${status.data?.running ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-muted text-muted-foreground"}`}>
            {status.data?.running ? "Running" : "Stopped"}
          </span>
          <Button className="ml-auto" variant="ghost" size="icon-xs" aria-label="Refresh MCP status" disabled={status.isFetching} onClick={() => void status.refetch()}>
            <RefreshCw className={status.isFetching ? "animate-spin" : ""} />
          </Button>
        </div>

        <p className="text-xs leading-5 text-muted-foreground">
          Exposes structured reports, bounded privacy and cryptography evidence, and managed defensive capture controls to an authenticated local AI agent.
        </p>

        <label className="grid gap-1.5 text-xs">
          Port
          <Input type="number" min={1024} max={65535} value={port} disabled={busy || status.data?.running} onChange={(event) => setPort(event.target.value)} />
        </label>

        <label className="grid gap-1.5 text-xs">
          Access token
          <div className="flex gap-2">
            <Input
              type="password"
              autoComplete="new-password"
              placeholder={status.data?.tokenConfigured ? "Token configured, enter a replacement" : "At least 24 characters"}
              value={accessToken}
              disabled={busy || status.data?.running}
              onChange={(event) => { setAccessToken(event.target.value); setSavedToken(false); }}
            />
            <Button type="button" variant="outline" size="sm" disabled={busy || status.data?.running} onClick={() => { setAccessToken(token()); setSavedToken(false); }}>Generate</Button>
            {accessToken && <Button type="button" variant="ghost" size="icon-sm" aria-label="Copy access token" title="Copy access token" onClick={() => void copy(accessToken, "Access token")}><Copy /></Button>}
          </div>
        </label>

        {savedToken && accessToken && (
          <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/5 p-2 text-[11px] text-amber-800 dark:text-amber-200">
            <KeyRound className="mt-0.5 size-3.5 shrink-0" />
            Token saved. Copy it now; Grapefruit stores only its hash and cannot display it again.
          </div>
        )}

        <div className="grid gap-1.5 text-xs">
          Endpoint
          <div className="flex items-center gap-2 rounded border bg-muted/20 px-2 py-1.5 font-mono text-[11px]">
            <span className="min-w-0 flex-1 truncate">{status.data?.url ?? `http://127.0.0.1:${port || "31339"}/mcp`}</span>
            <Button variant="ghost" size="icon-xs" aria-label="Copy MCP endpoint" title="Copy MCP endpoint" onClick={() => void copy(status.data?.url ?? `http://127.0.0.1:${port}/mcp`, "MCP endpoint")}><Copy /></Button>
          </div>
        </div>

        {error && <p role="alert" className="text-xs text-destructive">{error.message}</p>}

        <div className="flex items-center gap-2 border-t pt-3">
          {!status.data?.running && (
            <Button variant="outline" size="sm" disabled={busy || !port || (!accessToken && !status.data?.tokenConfigured)} onClick={() => config.mutate()}>
              {config.isPending ? <Loader2 className="animate-spin" /> : <Check />}Save settings
            </Button>
          )}
          <Button
            className="ml-auto"
            variant={status.data?.running ? "destructive" : "default"}
            size="sm"
            disabled={busy || status.isLoading || (!status.data?.running && !status.data?.tokenConfigured)}
            onClick={() => control.mutate(status.data?.running ? "stop" : "start")}
          >
            {control.isPending && <Loader2 className="animate-spin" />}
            {status.data?.running ? "Stop server" : "Start server"}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}
