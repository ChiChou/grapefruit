import { useState } from "react";
import { FileCode2 } from "lucide-react";
import { ArchiveGraph } from "./ArchiveGraph";
import { Button } from "@/components/ui/button";
import type { Model } from "@/lib/core-data";

export function CoreDataView({ model, inspect }: { model: Model; inspect: (id: number) => void }) {
  const [selected, select] = useState(0);
  const entity = model.entities[selected];
  if (!entity) return <p className="p-4 text-xs text-muted-foreground">No entities encoded in this model.</p>;
  return <div className="@container flex h-full min-h-0 flex-col">
    <div role="toolbar" aria-label="Core Data model" className="flex min-h-9 items-center gap-3 border-b px-3 text-xs">
      <select aria-label="Entity" className="min-w-0 max-w-72 bg-background py-1" value={selected} onChange={(event) => select(Number(event.target.value))}>{model.entities.map((entity, id) => <option key={id} value={id}>{entity.name}</option>)}</select>
      <span className="text-muted-foreground">{model.entities.length} entities</span>
      <Button size="xs" variant="ghost" className="ml-auto" onClick={() => inspect(entity.raw)}><FileCode2 />Archive object</Button>
    </div>
    <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row">
      <div className="min-h-52 min-w-0 flex-1"><ArchiveGraph archive={model.graph} selected={selected} select={select} semantic /></div>
      <aside aria-label="Entity properties" className="max-h-[45%] min-h-24 overflow-auto border-t @[1000px]:max-h-none @[1000px]:w-[26rem] @[1000px]:border-l @[1000px]:border-t-0">
        <div className="border-b px-3 py-2"><h2 className="text-sm font-medium">{entity.name}</h2><p className="font-mono text-xs text-muted-foreground">{entity.className}</p>{entity.parent !== undefined && <button className="text-xs text-primary" onClick={() => select(entity.parent!)}>Inherits {model.entities[entity.parent].name}</button>}</div>
        <h3 className="border-b px-3 py-2 text-xs text-muted-foreground">Attributes / {entity.attributes.length}</h3>
        {entity.attributes.map((property) => <button key={property.raw} onClick={() => inspect(property.raw)} className="flex w-full items-start gap-3 border-b border-border/30 px-3 py-2 text-left text-xs hover:bg-muted/40" title="Inspect archived attribute">
          <span className="min-w-0 flex-1 break-all font-mono">{property.name}{property.value !== undefined && <span className="mt-1 block text-muted-foreground">Default: {property.value}</span>}</span><span className="text-right text-muted-foreground">{property.type}{property.optional === "true" && <span className="block">Optional</span>}</span>
        </button>)}
        <h3 className="border-b px-3 py-2 text-xs text-muted-foreground">Relationships / {entity.relationships.length}</h3>
        {entity.relationships.map((property) => <div key={property.raw} className="border-b border-border/30 px-3 py-2 text-xs">
          <div className="flex items-center gap-2"><button className="min-w-0 flex-1 truncate text-left font-mono hover:underline" onClick={() => inspect(property.raw)} title="Inspect archived relationship">{property.name}</button><span className="font-mono text-muted-foreground">{property.count}</span></div>
          <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground">{property.target !== undefined ? <button className="text-primary hover:underline" onClick={() => select(property.target!)}>{model.entities[property.target].name}</button> : <span>Unresolved destination</span>}<span>{property.rule}</span>{property.inverse && <span>Inverse: {property.inverse}</span>}</div>
        </div>)}
      </aside>
    </div>
  </div>;
}
