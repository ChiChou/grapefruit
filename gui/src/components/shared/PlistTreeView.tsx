import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Tree, useBranch } from "./Tree";
import { ChevronRight, ChevronDown } from "lucide-react";

export type PlistValue = string | number | boolean | null | PlistValue[] | { [key: string]: PlistValue };

type Node = { key?: string; value: PlistValue; children?: Node[]; count?: number };

function build(value: PlistValue, key?: string, depth = 0, budget = { nodes: 0, text: 0, seen: new WeakSet<object>() }): Node {
  if (++budget.nodes > 20000 || depth > 64) throw new Error("Tree exceeds the 20,000 item or 64 level limit. Use Text to inspect the source.");
  if (typeof value === "string") budget.text += value.length;
  if (budget.text > 4 * 1024 * 1024) throw new Error("Tree exceeds the 4 MiB text limit. Use Text to inspect the source.");
  if (value && typeof value === "object") {
    if (budget.seen.has(value)) throw new Error("Circular inline value. Use Archive to inspect object references.");
    budget.seen.add(value);
  }
  const children = value !== null && typeof value === "object"
    ? Array.isArray(value) ? value.map((child, index) => build(child, `[${index}]`, depth + 1, budget)) : Object.entries(value).map(([name, child]) => build(child, name, depth + 1, budget))
    : undefined;
  if (value && typeof value === "object") budget.seen.delete(value);
  return { key, value, children, count: children?.length };
}

function filter(node: Node, query: string): Node | null {
  if (node.key?.toLowerCase().includes(query) || (!node.children && String(node.value).toLowerCase().includes(query))) return node;
  const children = node.children?.map((child) => filter(child, query)).filter((child): child is Node => child !== null);
  return children?.length ? { ...node, children } : null;
}

function scalar(value: PlistValue): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "[]";
  if (typeof value === "object") return "{}";
  return typeof value === "string" ? JSON.stringify(value) : String(value);
}

const columns = "grid grid-cols-[minmax(12rem,40%)_5.5rem_minmax(12rem,1fr)]";

function Branch({ node, depth = 0, expanded, revision }: { node: Node; depth?: number; expanded: boolean; revision: string }) {
  const [open, setOpen] = useBranch(expanded, revision);
  const children = !!node.children?.length;
  const type = node.value === null ? "null" : Array.isArray(node.value) ? "array" : typeof node.value === "object" ? "dictionary" : typeof node.value;
  const description = children ? `${Array.isArray(node.value) ? "[" : "{"}...${node.count} items${Array.isArray(node.value) ? "]" : "}"}` : scalar(node.value);
  return <>
    <div role="treeitem" tabIndex={-1} aria-label={`${node.key ? `${node.key}: ` : ""}${description}`} aria-level={depth + 1} aria-expanded={children ? open : undefined}
      onClick={() => { if (children) setOpen(!open); }}
      className={`${columns} min-h-8 items-start border-b border-border/30 text-xs hover:bg-muted/40 focus-visible:bg-accent focus-visible:outline-1 focus-visible:-outline-offset-1 focus-visible:outline-ring`}>
      <div className="flex min-w-0 items-start gap-1 py-1.5 pr-3" style={{ paddingLeft: depth * 16 + 8 }}>
        {children ? <button type="button" data-tree-toggle aria-hidden="true" tabIndex={-1} aria-expanded={open} className="flex size-4 shrink-0 items-center justify-center text-muted-foreground"
          onClick={(event) => { event.stopPropagation(); setOpen(!open); }}>{open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}</button> : <span className="size-4 shrink-0" />}
        <span className="min-w-0 break-all font-mono">{node.key ?? "—"}</span>
      </div>
      <span className="py-1.5 text-[11px] text-muted-foreground">{type}</span>
      <span className={`min-w-0 whitespace-pre-wrap break-all py-1.5 pr-3 font-mono ${node.children ? "text-muted-foreground" : "text-foreground/90"}`}>{node.children ? node.count ? `${node.count} items` : scalar(node.value) : typeof node.value === "string" ? node.value || '""' : scalar(node.value)}</span>
    </div>
    {open && children && <div role="group">{node.children!.map((child) => <Branch key={child.key} node={child} depth={depth + 1} expanded={expanded} revision={revision} />)}</div>}
  </>;
}

export default function PlistTreeView({ data, expanded, revision = 0, search = "" }: { data: PlistValue; expanded: boolean; revision?: number; search?: string }) {
  const { t } = useTranslation();
  const built = useMemo(() => {
    try { return { tree: build(data) }; }
    catch (error) { return { error: String(error) }; }
  }, [data]);
  const tree = built.tree;
  const query = search.trim().toLowerCase();
  const result = useMemo(() => tree && query ? filter(tree, query) : tree, [tree, query]);
  if (built.error) return <p role="alert" className="p-4 text-xs text-destructive">{built.error}</p>;
  return <div className="min-w-[32rem]">
    <div aria-hidden="true" className={`${columns} sticky top-0 z-10 border-b bg-background py-2 text-[11px] text-muted-foreground`}><span className="pl-7">{t("key")}</span><span>{t("type")}</span><span>{t("value")}</span></div>
    {result ? <Tree label={t("tree")}>{(result.children?.length ? result.children : [result]).map((node) => <Branch key={node.key ?? "root"} node={node} expanded={!!query || expanded} revision={`${expanded}:${revision}:${query}`} />)}</Tree>
      : <p role="status" className="p-4 text-xs text-muted-foreground">{t("no_results")}</p>}
  </div>;
}
