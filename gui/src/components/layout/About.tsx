import { lazy, Suspense, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, ChevronDown, Loader2 } from "lucide-react";
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import logo from "@/assets/grapefruit.svg";

const MarkdownFrame = lazy(() => import("../shared/MarkdownFrame"));

declare const __APP_VERSION__: string;
interface License { name: string; version: string; license: string; url?: string; scope: string[]; notices: { name: string; text: string }[] }
interface Catalog { entries: License[]; warnings: string[]; credits: string }
async function json<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`Unable to load (${response.status})`);
  return response.json();
}
function Licenses() {
  const query = useQuery({ queryKey: ["licenses"], queryFn: () => json<Catalog>("/licenses.json"), staleTime: Infinity });
  const [selected, setSelected] = useState<License>();
  const entries = query.data?.entries ?? [];
  return <>
    {query.isPending ? <div role="status" className="flex items-center gap-2 p-4 text-sm"><Loader2 className="size-4 animate-spin" />Loading licenses…</div> : query.error ? <div role="alert">{query.error.message} <Button variant="ghost" onClick={() => query.refetch()}>Retry</Button></div> : <>
      <div className="grid min-h-0 flex-1 grid-cols-[minmax(240px,1fr)_3fr] overflow-hidden rounded border">
        <div className="min-h-0 overflow-auto border-r" aria-label="Dependencies">
          {entries.map((item) => <button key={`${item.name}@${item.version}`} type="button" aria-pressed={selected === item} onClick={() => setSelected(item)} className={`flex min-h-13 w-full flex-col justify-center border-b px-3 py-2 text-left text-xs hover:bg-accent ${selected === item ? "bg-accent" : ""}`}>
              <span className="w-full truncate font-medium">{item.name} <span className="text-muted-foreground">{item.version}</span></span>
              <span className="w-full truncate text-muted-foreground">{item.license}</span>
            </button>)}
        </div>
        <div className="min-h-0 overflow-hidden">
          <Suspense fallback={<div role="status" className="p-4 text-xs">Loading documentation…</div>}>
            <MarkdownFrame markdown={selected ? `# ${selected.name}\n\n${selected.scope.join(" · ")}\n\n**${selected.license}**${selected.version ? ` · ${selected.version}` : ""}\n\n${selected.url ? `[Project ↗](${selected.url})` : ""}` : query.data?.credits ?? ""} notices={selected?.notices} />
          </Suspense>
        </div>
      </div>
      <div className="text-xs text-muted-foreground">{entries.length} libraries</div>
      {!!query.data?.warnings.length && <details className="text-xs text-muted-foreground"><summary>Some dependency metadata is unavailable</summary>{query.data.warnings.map((warning) => <p key={warning}>{warning}</p>)}</details>}
    </>}
  </>;
}
export function About() {
  const [open, setOpen] = useState(false);
  const [licenses, setLicenses] = useState(false);
  const info = useQuery({ queryKey: ["about-version"], queryFn: () => json<{ igf: string; frida: string; node?: string; platform?: string; arch?: string }>("/api/version"), enabled: open, staleTime: 60_000, retry: false });
  return <>
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger aria-label="About Grapefruit" className="flex shrink-0 items-center gap-2 rounded px-1 py-1 text-xs font-medium outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"><img src={logo} alt="" className="size-5" />Grapefruit<ChevronDown className="size-3 text-muted-foreground" /></PopoverTrigger>
      <PopoverContent align="start" className="w-80 gap-3">
        <div className="flex items-center gap-3"><img src={logo} alt="" className="size-9" /><div><PopoverTitle>Grapefruit</PopoverTitle><p className="text-xs text-muted-foreground">Version {info.data?.igf ?? __APP_VERSION__}</p></div></div>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
          {info.data && <><dt className="text-muted-foreground">Frida</dt><dd>{info.data.frida}</dd></>}
          {info.data?.node && <><dt className="text-muted-foreground">Node.js</dt><dd>{info.data.node}</dd></>}
          {info.data?.platform && <><dt className="text-muted-foreground">Server</dt><dd>{info.data.platform} · {info.data.arch}</dd></>}
          <dt className="text-muted-foreground">Browser</dt><dd>{navigator.language} · {window.devicePixelRatio}× display</dd>
        </dl>
        {info.error && <p className="text-xs text-muted-foreground">Server information unavailable</p>}
        <div className="flex gap-4 border-t pt-3 text-xs"><a href="https://github.com/ChiChou/grapefruit" target="_blank" rel="noreferrer" className="flex items-center gap-1 hover:underline">GitHub<ArrowUpRight className="size-3" /></a><a href="https://github.com/ChiChou" target="_blank" rel="noreferrer" className="flex items-center gap-1 hover:underline">ChiChou<ArrowUpRight className="size-3" /></a></div>
        <Button size="sm" variant="outline" onClick={() => { setOpen(false); setLicenses(true); }}>Open-source licenses</Button>
      </PopoverContent>
    </Popover>
    <Dialog open={licenses} onOpenChange={setLicenses}><DialogContent className="flex h-[min(720px,85vh)] w-[calc(100vw-4rem)] max-w-none flex-col sm:max-w-[1280px]"><DialogHeader><DialogTitle>Open-source licenses</DialogTitle><DialogDescription>Analysis libraries and their bundled license notices.</DialogDescription></DialogHeader>{licenses && <Licenses />}</DialogContent></Dialog>
  </>;
}
