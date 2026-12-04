import { ChevronDown, ChevronRight } from "lucide-react";
import type { Item } from "@/lib/analysis/types";
import { Tree, useBranch } from "../shared/Tree";

function Field({ name, value, depth = 0, expanded = false }: { name: string; value: unknown; depth?: number; expanded?: boolean }) {
  const [open, setOpen] = useBranch(expanded);
  const entries = value !== null && typeof value === "object" ? Object.entries(value) : undefined;
  const branch = !!entries?.length;
  const scalar = typeof value === "number" && /address|offset|entrypoint|flags|protection/.test(name) ? `0x${value.toString(16)}` : String(value ?? "null");
  return <>
    <div role="treeitem" aria-level={depth + 1} aria-expanded={branch ? open : undefined} tabIndex={-1}
      className="flex min-w-max items-center gap-1 py-1 pr-3 text-xs hover:bg-accent/50 focus-visible:outline-1 focus-visible:outline-ring"
      style={{ paddingLeft: depth * 14 + 4 }} onClick={() => branch && setOpen(!open)}>
      {branch ? <button type="button" data-tree-toggle aria-hidden="true" tabIndex={-1} className="shrink-0" onClick={(event) => { event.stopPropagation(); setOpen(!open); }}>{open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}</button> : <span className="w-3.5 shrink-0" />}
      <span className={depth === 0 ? "font-medium" : "text-muted-foreground"}>{name}</span>
      {!branch && <span className="ml-2 font-mono">{entries ? Array.isArray(value) ? "[]" : "{}" : scalar}</span>}
      {branch && Array.isArray(value) && <span className="ml-1 text-muted-foreground">{entries.length}</span>}
    </div>
    {branch && open && entries.map(([key, child]) => <Field key={key} name={Array.isArray(value) && child && typeof child === "object" && "name" in child ? `${key}: ${child.name}` : key} value={child} depth={depth + 1} />)}
  </>;
}

export function CommandTree({ items, expanded = false }: { items: Item[]; expanded?: boolean }) {
  return <div className="min-h-0 flex-1 overflow-auto"><Tree label="Load commands">
    {items.map((item) => {
      let value: Record<string, unknown>;
      try { value = JSON.parse(item.detail ?? "{}"); } catch { value = { detail: item.detail }; }
      return <Field key={item.id} name={`${Number(item.id.split(":").at(-1)) + 1}. ${item.name}`} value={value.fields ?? value} expanded={expanded} />;
    })}
  </Tree></div>;
}
