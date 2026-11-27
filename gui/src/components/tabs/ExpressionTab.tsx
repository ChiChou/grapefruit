import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { GitBranch, Play, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Loading } from "@/components/shared/Loading";
import { Status, useSession } from "@/context/SessionContext";
import type { Detail, Family, Node, Tree } from "@agent/fruity/modules/expression";

const examples: Record<Family, string> = {
  predicate: "name BEGINSWITH[c] 'a' AND score >= 80",
  expression: "FUNCTION(name, 'uppercaseString')",
};
const width = 220;
const height = 66;
const stepX = 280;
const stepY = 132;
const inset = 44;
const strokes: Record<Node["kind"], string> = {
  predicate: "#8b5cf6",
  expression: "#3b82f6",
  value: "#10b981",
  reference: "#71717a",
};
const caption = (value: string, max: number) =>
  value.length > max ? `${value.slice(0, max - 1)}…` : value;

type Spot = { node: Node; x: number; y: number };
type Link = { from: Spot; to: Spot; edge: string };
type Params = { family?: Family; source?: string; request?: string };
type Job = { source: string; family: Family; detail: Detail };

function initial(node: Node, depth = 0, result = new Set<number>()) {
  if (depth < 2 && node.children.length) result.add(node.id);
  for (const child of node.children) initial(child, depth + 1, result);
  return result;
}

function ExpressionGraph({ root }: { root: Node }) {
  const [open, setOpen] = useState(() => initial(root));
  const graph = useMemo(() => {
    const spots: Spot[] = [];
    let column = 0;
    let deepest = 0;
    const visit = (node: Node, depth: number): Spot => {
      deepest = Math.max(deepest, depth);
      const children = open.has(node.id)
        ? node.children.map((child) => visit(child, depth + 1))
        : [];
      const x = children.length
        ? children.reduce((sum, child) => sum + child.x, 0) / children.length
        : inset + column++ * stepX;
      const spot = { node, x, y: inset + depth * stepY };
      spots.push(spot);
      return spot;
    };
    visit(root, 0);
    const byId = new Map(spots.map((spot) => [spot.node.id, spot]));
    const links: Link[] = [];
    for (const from of spots) {
      if (!open.has(from.node.id)) continue;
      for (const child of from.node.children) {
        const to = byId.get(child.id);
        if (to) links.push({ from, to, edge: child.edge });
      }
    }
    return {
      spots,
      links,
      width: inset * 2 + Math.max(0, column - 1) * stepX + width,
      height: inset * 2 + deepest * stepY + height,
    };
  }, [open, root]);
  const toggle = (node: Node) => {
    if (!node.children.length) return;
    setOpen((current) => {
      const next = new Set(current);
      if (next.has(node.id)) next.delete(node.id);
      else next.add(node.id);
      return next;
    });
  };
  return <div className="h-full min-h-0 overflow-auto bg-muted/10">
    <div className="flex h-max min-h-full w-max min-w-full items-center justify-center p-6">
    <svg role="group" aria-label="Foundation expression graph" width={graph.width} height={graph.height} className="shrink-0">
      {graph.links.map(({ from, to, edge }) => {
        const x1 = from.x + width / 2, y1 = from.y + height;
        const x2 = to.x + width / 2, y2 = to.y;
        const middle = (y1 + y2) / 2;
        return <g key={`${from.node.id}:${to.node.id}`}>
          <path d={`M ${x1} ${y1} C ${x1} ${middle}, ${x2} ${middle}, ${x2} ${y2}`} fill="none" stroke="#52525b" strokeWidth="1.25" />
          <text x={(x1 + x2) / 2} y={middle - 6} textAnchor="middle" className="fill-muted-foreground text-[10px]">{caption(edge, 22)}</text>
        </g>;
      })}
      {graph.spots.map(({ node, x, y }) => {
        const expandable = node.children.length > 0;
        const expanded = open.has(node.id);
        return <g key={node.id} transform={`translate(${x} ${y})`} role="button" tabIndex={0} aria-label={`${node.type} ${node.label}`} aria-expanded={expandable ? expanded : undefined} className={expandable ? "cursor-pointer outline-none" : "outline-none"} onClick={() => toggle(node)} onKeyDown={(event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            toggle(node);
          }
        }}>
          <rect width={width} height={height} rx="6" className="fill-background" stroke={strokes[node.kind]} strokeWidth={expanded ? 2 : 1.25} />
          <text x="12" y="23" className="fill-foreground text-xs font-medium">{caption(node.label, node.behavior ? 21 : 28)}</text>
          {node.behavior && <circle cx={width - 15} cy="19" r="4" fill="#f59e0b"><title>{node.behavior}</title></circle>}
          <text x="12" y="43" className="fill-muted-foreground font-mono text-[10px]">{caption(node.type, 32)}</text>
          {node.edge !== "root" && node.detail && <text x="12" y="58" className="fill-muted-foreground font-mono text-[10px]">{caption(node.detail, 30)}</text>}
          {expandable && <g transform={`translate(${width - 25} ${height - 24})`}>
            <rect width="18" height="18" rx="4" className="fill-muted stroke-border" />
            <text x="9" y="13" textAnchor="middle" className="fill-muted-foreground text-[11px]">{expanded ? "−" : `+${node.children.length}`}</text>
          </g>}
        </g>;
      })}
    </svg>
    </div>
  </div>;
}

export function ExpressionTab({ params }: { params: Params }) {
  const { fruity, status } = useSession();
  const firstFamily = params.family ?? "predicate";
  const [family, setFamily] = useState<Family>(firstFamily);
  const [detail, setDetail] = useState<Detail>("standard");
  const [source, setSource] = useState(params.source ?? examples[firstFamily]);
  const request = useRef<string | undefined>(undefined);
  const rendered = useRef<string | undefined>(undefined);
  const parse = useMutation<Tree, Error, Job>({
    mutationFn: (job) => fruity!.expression.parse(job.source, job.family, job.detail),
  });
  const parseRef = useRef(parse);
  parseRef.current = parse;
  useEffect(() => {
    if (!params.request) return;
    const nextFamily = params.family ?? "predicate";
    const nextSource = params.source ?? examples[nextFamily];
    if (request.current !== params.request) {
      request.current = params.request;
      setFamily(nextFamily);
      setSource(nextSource);
      parseRef.current.reset();
    }
    if (rendered.current !== params.request && nextSource && fruity && status === Status.Ready) {
      rendered.current = params.request;
      parseRef.current.mutate({ source: nextSource, family: nextFamily, detail });
    }
  }, [detail, params.family, params.request, params.source, fruity, status]);
  const run = () => parse.mutate({ source, family, detail });
  const change = (next: Family) => {
    setFamily(next);
    setSource(examples[next]);
    parse.reset();
  };
  return <div className="flex h-full min-h-0 flex-col">
    <div role="toolbar" aria-label="Predicate explorer" className="flex min-h-11 shrink-0 items-center gap-2 border-b px-2">
      <div className="flex shrink-0 gap-1">
        <Button size="xs" variant={family === "predicate" ? "secondary" : "ghost"} aria-pressed={family === "predicate"} onClick={() => change("predicate")}>NSPredicate</Button>
        <Button size="xs" variant={family === "expression" ? "secondary" : "ghost"} aria-pressed={family === "expression"} onClick={() => change("expression")}>NSExpression</Button>
      </div>
      <Input aria-label={family === "predicate" ? "NSPredicate format" : "NSExpression format"} placeholder={family === "predicate" ? "NSPredicate format" : "NSExpression format"} value={source} onChange={(event) => setSource(event.target.value)} onKeyDown={(event) => {
        if (event.key === "Enter") run();
      }} className="h-8 min-w-0 flex-1 font-mono text-xs" spellCheck={false} maxLength={4096} />
      <select aria-label="Graph detail" value={detail} onChange={(event) => setDetail(event.target.value as Detail)} className="h-8 rounded border bg-background px-2 text-xs">
        <option value="compact">Compact</option>
        <option value="standard">Standard</option>
        <option value="deep">Deep</option>
      </select>
      <Button size="sm" disabled={!source.trim() || !fruity || status !== Status.Ready || parse.isPending} onClick={run}><Play />Parse</Button>
    </div>
    {parse.error && <p role="alert" className="shrink-0 border-b px-3 py-2 text-xs text-destructive">{parse.error.message}</p>}
    <main className="relative min-h-0 flex-1">
      {parse.isPending ? <Loading /> : parse.data ? <>
        <ExpressionGraph key={`${parse.data.family}-${parse.data.source}-${detail}`} root={parse.data.root} />
        {parse.data.truncated && <span className="absolute right-3 top-3 flex items-center gap-1 rounded border bg-background/90 px-2 py-1 text-xs text-amber-600 shadow-sm dark:text-amber-400"><ShieldAlert className="size-3.5" />Bounded result</span>}
      </> : <div className="grid h-full place-items-center"><div className="text-center"><GitBranch className="mx-auto mb-2 size-7 text-muted-foreground" /><p className="text-sm text-muted-foreground">Enter a Foundation format</p></div></div>}
    </main>
  </div>;
}
