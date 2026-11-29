import { GitBranch, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverDescription, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { useDock } from "@/context/DockContext";
import { behaviors, type Archive } from "@/lib/keyed-archive";

export type BehaviorSource = { archive: Archive; label?: string };

export function ArchiveBehaviors({ sources, select }: { sources: BehaviorSource[]; select?: (source: BehaviorSource, id: number) => void }) {
  const { openSingletonPanel } = useDock();
  const rows = sources.flatMap((source) => behaviors(source.archive).map((behavior) => ({ behavior, source })));
  if (!rows.length) return null;
  return <Popover>
    <PopoverTrigger render={<Button variant="ghost" size="xs" className="text-violet-600 dark:text-violet-400" aria-label={`${rows.length} behavior-bearing ${rows.length === 1 ? "object" : "objects"}`} />}><ShieldAlert />{rows.length}</PopoverTrigger>
    <PopoverContent align="end" className="max-h-[min(32rem,var(--available-height))] w-[min(34rem,var(--available-width))] gap-2 overflow-auto p-0">
      <div className="border-b p-3">
        <PopoverTitle>Behavior-bearing objects</PopoverTitle>
        <PopoverDescription className="mt-1 text-xs">Archive objects stay inert. Predicates Explorer reconstructs only a stored format and never evaluates it.</PopoverDescription>
      </div>
      <div className="divide-y">
        {rows.map(({ behavior, source }, index) => {
          const name = behavior.kind === "class" ? behavior.name ?? behavior.type : behavior.type;
          const detail = behavior.kind === "class" && behavior.base ? `${behavior.base} base` : behavior.kind;
          const content = <span className="min-w-0 flex-1"><span className="block truncate font-mono text-xs">{name}</span><span className="block truncate text-[11px] text-muted-foreground">{source.label ? `${source.label} / ` : ""}object #{behavior.id} / {detail}</span></span>;
          return <div key={`${index}-${behavior.id}`} className="flex items-center gap-1 px-1 py-1">
            {select ? <button type="button" className="flex min-w-0 flex-1 items-center px-2 py-1 text-left hover:bg-muted/50" onClick={() => select(source, behavior.id)}>{content}</button> : <div className="flex min-w-0 flex-1 items-center px-2 py-1">{content}</div>}
            {behavior.kind !== "class" && <Button variant="ghost" size="xs" aria-label={`Open ${name} in Predicates Explorer`} title="Open in Predicates Explorer" onClick={() => {
              select?.(source, behavior.id);
              openSingletonPanel({ id: "expression_tab", component: "expression", title: "Predicates Explorer", params: { family: behavior.kind, source: behavior.source ?? "", request: crypto.randomUUID() } });
            }}><GitBranch />Open</Button>}
          </div>;
        })}
      </div>
    </PopoverContent>
  </Popover>;
}
