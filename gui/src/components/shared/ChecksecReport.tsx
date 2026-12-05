import { useState } from "react";
import { CheckCircle2, CircleHelp, Info, Minus, TriangleAlert, ChevronRight } from "lucide-react";
import type { Check, Result } from "../../../../agent/src/common/checksec/types";

const states = {
  pass: { label: "Pass", icon: CheckCircle2, tone: "text-emerald-700 dark:text-emerald-400" },
  fail: { label: "Attention", icon: TriangleAlert, tone: "text-amber-700 dark:text-amber-400" },
  unknown: { label: "Unknown", icon: CircleHelp, tone: "text-muted-foreground" },
  informational: { label: "Info", icon: Info, tone: "text-muted-foreground" },
  not_applicable: { label: "Not applicable", icon: Minus, tone: "text-muted-foreground" },
};
const categories: Record<string, string> = { header: "Image protections", symbols: "Compiler protections & symbols", sections: "Memory permissions", load_commands: "Loader policy", codesign: "Signing" };

export function CheckBadge({ check }: { check?: Check }) {
  const state = states[check?.status ?? "unknown"];
  const Icon = state.icon;
  return <span className={`inline-flex items-center gap-1.5 text-xs ${state.tone}`} title={`${state.label}${check?.evidence.length ? `\n${check.evidence.map((e) => e.description).join("\n")}` : ""}`}><Icon aria-label={state.label} className="size-3.5 shrink-0" /><span>{check?.value ?? "Unavailable"}</span></span>;
}

export function ChecksecReport({ result }: { result: Result }) {
  const [filter, setFilter] = useState<Check["status"]>();
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const visible = result.checks.filter((check) => !filter || check.status === filter);
  const allExpanded = visible.length > 0 && visible.every((check) => expanded.has(check.id));
  const groups = new Map<string, Check[]>();
  for (const check of result.checks) {
    if (filter && check.status !== filter) continue;
    const group = groups.get(check.category) ?? [];
    group.push(check); groups.set(check.category, group);
  }
  return <section aria-label={`${result.arch} security report`} className="mx-auto w-full max-w-5xl px-4 py-4 sm:px-6">
    <header className="mb-5 flex flex-wrap items-center justify-between gap-3">
      <h3 className="flex items-center gap-2 text-sm font-medium">{result.arch}<span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">{result.file_type}</span></h3>
      <div className="flex items-center gap-3"><span className="text-xs text-muted-foreground">{result.source === "memory" ? "Live module" : "File analysis"}</span><button type="button" disabled={!visible.length} onClick={() => setExpanded((previous) => { const next = new Set(previous); for (const check of visible) { if (allExpanded) next.delete(check.id); else next.add(check.id); } return next; })} className="rounded px-2 py-1 text-xs hover:bg-muted disabled:opacity-50">{allExpanded ? "Collapse all" : "Expand all"}</button></div>
      <div role="group" aria-label="Filter checks" className="flex w-full flex-wrap gap-1">
        <button type="button" aria-pressed={!filter} onClick={() => setFilter(undefined)} className="rounded px-2 py-1 text-xs text-muted-foreground hover:bg-muted aria-pressed:bg-muted aria-pressed:text-foreground">All <span className="ml-1 tabular-nums">{result.checks.length}</span></button>
        {(Object.keys(states) as Check["status"][]).map((status) => {
          const count = result.checks.filter((check) => check.status === status).length;
          if (!count) return null;
          const { label, icon: Icon, tone } = states[status];
          return <button key={status} type="button" aria-pressed={filter === status} onClick={() => setFilter(filter === status ? undefined : status)} className={`flex items-center gap-1.5 rounded px-2 py-1 text-xs hover:bg-muted aria-pressed:bg-muted ${tone}`}><Icon className="size-3.5" />{label}<span className="tabular-nums">{count}</span></button>;
        })}
      </div>
    </header>
    {result.errors.length > 0 && <div role="alert" className="mb-4 space-y-1 rounded border border-amber-600/25 bg-amber-500/5 p-3 text-xs text-amber-700 dark:text-amber-400">{result.errors.map((error, i) => <p key={i}>{error}</p>)}</div>}
    <div className="space-y-5">
      {[...groups].map(([category, checks]) => <section key={category} aria-label={categories[category] ?? category}>
        <h4 className="mb-1 px-2 text-[11px] font-medium text-muted-foreground">{categories[category] ?? category}</h4>
        <div className="divide-y divide-border/60 border-y border-border/60">
          {checks.map((check) => <details key={check.id} open={expanded.has(check.id)} onToggle={(event) => { const open = event.currentTarget.open; setExpanded((previous) => { if (previous.has(check.id) === open) return previous; const next = new Set(previous); if (open) next.add(check.id); else next.delete(check.id); return next; }); }} className="group text-xs">
            <summary className="grid cursor-pointer list-none grid-cols-[16px_minmax(0,1fr)_minmax(120px,35%)] items-center gap-2 rounded-sm px-2 py-2.5 hover:bg-muted/50 focus-visible:outline-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
              <ChevronRight className="size-3.5 text-muted-foreground transition-transform group-open:rotate-90" />
              <span className="font-medium">{check.name}</span><CheckBadge check={check} />
            </summary>
            <div className="space-y-3 pb-3 pl-8 pr-3 leading-relaxed text-muted-foreground">
              {check.evidence.length ? check.evidence.map((e, i) => <div key={i}><p className="max-w-3xl break-words">{e.description}</p><p className="mt-1 flex flex-wrap gap-x-3 text-[10px]"><span>{e.strategy}</span><span>Confidence: {e.confidence}</span></p></div>) : <p>No evidence available.</p>}
            </div>
          </details>)}
        </div>
      </section>)}
      {!groups.size && <p className="p-2 text-xs text-muted-foreground">No checks match this filter.</p>}
    </div>
  </section>;
}
