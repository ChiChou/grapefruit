import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { SourceLink, type EvidenceSource } from "./EvidenceSource";
import { endpoint } from "@/lib/analysis/findings";

export interface TrafficParams { endpoint?: string; requestId?: string; source?: EvidenceSource }

export function TrafficFilter({ source, scope, clear, search, setSearch }: {
  source?: EvidenceSource; scope: string; clear(): void; search: string; setSearch(value: string): void;
}) {
  return <div className="flex min-h-9 shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1 text-xs">
    <Input data-search className="h-7 min-w-32 max-w-xs flex-1 text-xs" aria-label="Filter requests" placeholder="Filter method or URL" value={search} onChange={(event) => setSearch(event.target.value)} />
    {scope && <><span className="min-w-0 max-w-sm truncate font-mono" title={endpoint(scope)}>Endpoint: {endpoint(scope)}</span><Button variant="ghost" size="sm" onClick={clear}>Clear endpoint</Button></>}
    <SourceLink source={source} />
  </div>;
}
