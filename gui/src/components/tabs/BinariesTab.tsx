import { useState } from "react";
import type { ViewProps } from "@/lib/workspace";
import { usePlatformQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { panel } from "@/lib/disasm/panels";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

export function BinariesTab(_props: ViewProps) {
  const { openFilePanel } = useDock();
  const [filter, setFilter] = useState("");
  const [path, setPath] = useState("");
  const modules = usePlatformQuery(["modules"], (api) => api.symbol.modules(), { retry: false });
  const dependencies = usePlatformQuery(["module-dependencies", path], (api) => api.symbol.dependencies(path), { enabled: !!path, retry: false });
  const items = (modules.data ?? []).filter((mod) => `${mod.name} ${mod.path}`.toLowerCase().includes(filter.toLowerCase()));
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 gap-2 border-b p-2"><Input aria-label="Filter modules" value={filter} onChange={(event) => setFilter(event.target.value)} /><Button size="sm" variant="ghost" disabled={modules.isFetching} onClick={() => void modules.refetch()}>Refresh</Button></div>
    {modules.error && <p role="alert" className="p-3 text-xs text-destructive">{modules.error.message}</p>}
    <div className="min-h-0 flex-1 overflow-auto"><table className="w-full text-left text-xs"><thead className="sticky top-0 bg-background"><tr className="border-b"><th className="p-2">Module</th><th className="p-2">Address</th><th className="p-2">Size</th><th className="p-2">Views</th></tr></thead><tbody>
      {items.map((mod) => <tr key={mod.path} className="border-b align-top hover:bg-muted/40"><td className="p-2"><button className="hover:underline text-left" aria-label={`Dependencies for ${mod.name}`} onClick={() => setPath((path) => path === mod.path ? "" : mod.path)}>{mod.name}{mod.main ? " (main)" : ""}</button><div className="text-muted-foreground break-all">{mod.path}</div></td><td className="p-2 font-mono">{mod.base}</td><td className="p-2 tabular-nums">{mod.size.toLocaleString()}</td><td className="p-2 whitespace-nowrap">
        <Button size="xs" variant="ghost" onClick={() => openFilePanel({ id: `overview:${mod.path}`, component: "binaryOverview", title: `${mod.name}: Overview`, params: { modulePath: mod.path } })}>Overview</Button>
        <Button size="xs" variant="ghost" onClick={() => openFilePanel(panel(mod, "hex", mod.base))}>Hex</Button>
        <Button size="xs" variant="ghost" onClick={() => openFilePanel(panel(mod, "sections", mod.base))}>Sections</Button>
      </td></tr>)}
    </tbody></table>{modules.isPending ? <p role="status" className="p-3 text-xs">Loading modules…</p> : !items.length && !modules.error && <p className="p-3 text-xs">No matching modules</p>}</div>
    {path && <div className="max-h-48 shrink-0 overflow-auto border-t p-3 text-xs"><h3 className="mb-2 font-medium">Dependencies · {path.split("/").at(-1)}</h3>{dependencies.error ? <p role="alert" className="text-destructive">{dependencies.error.message}</p> : dependencies.isPending ? <p>Loading dependencies…</p> : dependencies.data?.length ? dependencies.data.map((name) => <p key={name} className="font-mono break-all">{name}</p>) : <p>No declared dependencies</p>}</div>}
  </div>;
}
