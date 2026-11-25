import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useMutation } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, RefreshCw } from "lucide-react";
import type { PinNode } from "@agent/common/pins";
import { Status, useSession } from "@/context/SessionContext";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { useHooks } from "@/lib/use-hooks";
import { useList } from "@/lib/use-list";

export function HooksPanel() {
  const { t } = useTranslation();
  const { platform, fruity, droid, status } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const query = useHooks();
  const [expanded, setExpanded] = useState(new Set<string>());
  const ref = useRef<HTMLDivElement>(null);
  const keys = useList(ref, { selector: '[role="treeitem"]' });
  const mutation = useMutation({ mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
    try {
      const result = await api!.pins.set(id, enabled);
      if (result.errors.length) throw new Error(result.errors.map((error) => `${t(`hook_${error.id}`, error.id)}: ${error.message}`).join("\n"));
    } finally { await query.refetch(); }
  } });
  const reload = useMutation({ mutationFn: async () => { await api!.pins.refresh(); await query.refetch(); } });
  const expand = (id: string, open: boolean) => setExpanded((old) => {
    const next = new Set(old); if (open) next.add(id); else next.delete(id); return next;
  });
  const row = (node: PinNode, depth = 0, parent?: string): React.ReactNode => {
    const open = expanded.has(node.id);
    const disabled = status !== Status.Ready || mutation.isPending || reload.isPending || (!node.available && !node.active);
    const label = node.label ?? t(`hook_${node.id}`, node.id);
    const toggle = () => { if (!disabled) mutation.mutate({ id: node.id, enabled: node.state !== "on" }); };
    return <div key={node.id} role="none">
      <div role="treeitem" tabIndex={-1} aria-label={label} aria-level={depth + 1} aria-expanded={node.children ? open : undefined} aria-checked={node.state === "mixed" ? "mixed" : node.active} aria-disabled={disabled} data-id={node.id} data-parent={parent}
        className="tree-row flex min-h-8 cursor-pointer items-center gap-2 rounded-sm pr-2 text-xs hover:bg-muted/50 aria-disabled:opacity-50"
        style={{ paddingLeft: 4 + depth * 16 }}
        onClick={toggle}
        onKeyDown={(event) => {
          if (event.key === " " || event.key === "Enter") { event.preventDefault(); toggle(); }
          else if (event.key === "ArrowRight") {
            event.preventDefault();
            if (node.children) { if (!open) expand(node.id, true); else ref.current?.querySelector<HTMLElement>(`[data-parent="${CSS.escape(node.id)}"]`)?.focus(); }
          } else if (event.key === "ArrowLeft") {
            event.preventDefault();
            if (node.children && open) expand(node.id, false);
            else if (parent) ref.current?.querySelector<HTMLElement>(`[data-id="${CSS.escape(parent)}"]`)?.focus();
          }
        }}>
        {node.children ? <button tabIndex={-1} type="button" aria-label={`${t(open ? "collapse" : "expand")} ${label}`} onClick={(e) => { e.stopPropagation(); expand(node.id, !open); }} className="flex size-4 shrink-0 items-center justify-center text-muted-foreground">{open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}</button> : <span className="size-4 shrink-0" />}
        <Checkbox tabIndex={-1} aria-label={label} checked={node.state === "on"} indeterminate={node.state === "mixed"} disabled={disabled} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()} onCheckedChange={toggle} />
        <span className={`min-w-0 flex-1 truncate ${node.label ? "font-mono text-[11px]" : ""}`} title={t(`hook_${node.id}_desc`, label)}>{label}</span>
        {node.children && <span className="text-[10px] tabular-nums text-muted-foreground">{node.activeCount}/{node.count}</span>}
      </div>
      {node.children && open && <div role="group">{node.children.map((child) => row(child, depth + 1, node.id))}</div>}
    </div>;
  };
  return <div className="flex h-full min-h-0 flex-col">
    <div className="flex h-9 shrink-0 items-center gap-1 border-b px-2">
      <span className="flex-1 px-1 text-xs text-muted-foreground">{t("hook_builtin")}</span>
      <Button variant="ghost" size="icon-sm" data-action="refresh" aria-label={t("reload")} title={t("reload")} disabled={status !== Status.Ready || query.isFetching || mutation.isPending || reload.isPending} onClick={() => reload.mutate()}><RefreshCw className="size-3.5" /></Button>
    </div>
    {(query.error || mutation.error || reload.error) && <p role="alert" className="whitespace-pre-line px-3 py-2 text-xs text-destructive">{(query.error || mutation.error || reload.error)?.message}</p>}
    <div ref={ref} {...keys} role="tree" aria-label={t("hook_templates")} className="min-h-0 flex-1 overflow-auto p-1">
      {query.data?.tree.filter((node) => !node.capture).map((node) => row(node))}
    </div>
  </div>;
}
