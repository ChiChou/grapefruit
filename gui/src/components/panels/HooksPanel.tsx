import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useMutation } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, RefreshCw, Loader2 } from "lucide-react";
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
  const [draft, setDraft] = useState<{ id: string; enabled: boolean }[]>([]);
  const [loading, setLoading] = useState(new Set<string>());
  const [errors, setErrors] = useState<Record<string, string>>({});
  const ref = useRef<HTMLDivElement>(null);
  const keys = useList(ref, { selector: '[role="treeitem"]' });
  const mutation = useMutation({ mutationFn: async () => {
    try {
      const result = await api!.pins.apply(draft);
      if (result.errors.length) throw new Error(result.errors.map((error) => `${error.id}: ${error.message}`).join("\n"));
      setDraft([]);
    } finally { await query.refetch(); }
  } });
  const reload = useMutation({ mutationFn: async () => { await api!.pins.refresh(); await query.refetch(); } });
  const load = async (node: PinNode) => {
    if (loading.has(node.id) || node.loaded !== false) return;
    setLoading((old) => new Set(old).add(node.id));
    setErrors((old) => { const next = { ...old }; delete next[node.id]; return next; });
    try { await api!.pins.branch(node.id); await query.refetch(); }
    catch (error) { setErrors((old) => ({ ...old, [node.id]: String(error) })); }
    finally { setLoading((old) => { const next = new Set(old); next.delete(node.id); return next; }); }
  };
  const expand = (node: PinNode, open: boolean) => {
    setExpanded((old) => { const next = new Set(old); if (open) next.add(node.id); else next.delete(node.id); return next; });
    if (open) void load(node);
  };
  const desired = (node: PinNode, ancestors: string[] = []): PinNode => {
    const action = [...draft].reverse().find((change) => change.id === node.id || ancestors.includes(change.id));
    const children = node.children?.map((child) => desired(child, [...ancestors, node.id]));
    const active = action && (node.available || node.active) ? action.enabled : node.active;
    const activeCount = children ? children.reduce((sum, child) => sum + child.activeCount, 0) : Number(active);
    const state = children ? !activeCount ? "off" : activeCount === node.count ? "on" : "mixed" : active ? "on" : "off";
    return { ...node, children, active: children ? activeCount > 0 : active, activeCount, state };
  };
  const row = (node: PinNode, depth = 0, parent?: string): React.ReactNode => {
    const open = expanded.has(node.id);
    const disabled = status !== Status.Ready || mutation.isPending || reload.isPending || loading.has(node.id) || (!node.available && !node.active);
    const label = node.label ?? t(`hook_${node.id}`, node.id);
    const toggle = () => { if (!disabled) setDraft((old) => [...old, { id: node.id, enabled: node.state !== "on" }]); };
    return <div key={node.id} role="none">
      <div role="treeitem" tabIndex={-1} aria-label={label} aria-level={depth + 1} aria-expanded={node.branch ? open : undefined} aria-checked={node.state === "mixed" ? "mixed" : node.active} aria-disabled={disabled} aria-busy={loading.has(node.id)} data-id={node.id} data-parent={parent}
        className="tree-row flex min-h-8 cursor-pointer items-center gap-2 rounded-sm pr-2 text-xs hover:bg-muted/50 aria-disabled:opacity-50"
        style={{ paddingLeft: 4 + depth * 16 }}
        onClick={toggle}
        onKeyDown={(event) => {
          if (event.key === " " || event.key === "Enter") { event.preventDefault(); toggle(); }
          else if (event.key === "ArrowRight") {
            event.preventDefault();
            if (node.branch) { if (!open) expand(node, true); else ref.current?.querySelector<HTMLElement>(`[data-parent="${CSS.escape(node.id)}"]`)?.focus(); }
          } else if (event.key === "ArrowLeft") {
            event.preventDefault();
            if (node.branch && open) expand(node, false);
            else if (parent) ref.current?.querySelector<HTMLElement>(`[data-id="${CSS.escape(parent)}"]`)?.focus();
          }
        }}>
        {node.branch ? <button tabIndex={-1} type="button" aria-label={`${t(open ? "collapse" : "expand")} ${label}`} onClick={(e) => { e.stopPropagation(); expand(node, !open); }} className="flex size-4 shrink-0 items-center justify-center text-muted-foreground">{loading.has(node.id) ? <Loader2 className="size-3 animate-spin" /> : open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}</button> : <span className="size-4 shrink-0" />}
        <Checkbox tabIndex={-1} aria-label={label} checked={node.state === "on"} indeterminate={node.state === "mixed"} disabled={disabled} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()} onCheckedChange={toggle} />
        <span className={`min-w-0 flex-1 truncate ${node.label ? "font-mono text-[11px]" : ""}`} title={t(`hook_${node.id}_desc`, label)}>{label}</span>
        {node.branch && node.loaded !== false && <span className="text-[10px] tabular-nums text-muted-foreground">{node.activeCount}/{node.count}</span>}
      </div>
      {open && loading.has(node.id) && <div role="status" className="px-8 py-2 text-xs text-muted-foreground">{t("loading")}</div>}
      {open && errors[node.id] && <div role="alert" className="px-8 py-2 text-xs text-destructive">{errors[node.id]} <Button size="xs" variant="ghost" onClick={() => void load(node)}>{t("retry")}</Button></div>}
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
      {query.isLoading && <Loader2 role="status" aria-label={t("loading")} className="m-3 size-4 animate-spin" />}
      {query.data?.tree.filter((node) => !node.capture).map((node) => row(desired(node)))}
    </div>
    <div className="flex h-10 shrink-0 items-center justify-end gap-2 border-t px-2">
      <Button size="xs" variant="ghost" disabled={!draft.length || mutation.isPending} onClick={() => { setDraft([]); mutation.reset(); }}>{t("discard")}</Button>
      <Button size="xs" disabled={!draft.length || status !== Status.Ready || mutation.isPending || reload.isPending || loading.size > 0} onClick={() => mutation.mutate()}>{mutation.isPending && <Loader2 className="size-3 animate-spin" />}{t("apply")}</Button>
    </div>
  </div>;
}
