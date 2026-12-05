import { prepare } from "../files/CloseFile";
import { retain, sync } from "@/lib/analysis/lifetime";
import { useEffect, useState } from "react";
import { Link, useMatch, useNavigate } from "react-router";
import { FileCode, Package, Plus, X } from "lucide-react";
import { useFiles } from "../files/data";

const storage = "binary-workspaces";
function restored(): string[] {
  try { const value: unknown = JSON.parse(sessionStorage.getItem(storage) ?? "[]"); return Array.isArray(value) ? value.filter((id): id is string => typeof id === "string") : []; } catch { return []; }
}

export function BinaryWorkspaces({ visible }: { visible: boolean }) {
  const active = useMatch("/files/:id")?.params.id;
  const navigate = useNavigate();
  const files = useFiles();
  const [opened, setOpened] = useState(restored);
  useEffect(() => { if (active) retain(`binary:${active}`, active); }, [active]);
  useEffect(() => { if (files.data) sync("binary:", [...new Set([...opened, ...(active ? [active] : [])])].map((id) => [id, id])); }, [opened, active, files.data]);
  useEffect(() => {
    if (!files.data) return;
    const known = new Set(files.data.map((file) => file.id));
    setOpened((old) => {
      const next = old.filter((id) => known.has(id));
      if (active && known.has(active) && !next.includes(active)) next.push(active);
      return next.length === old.length && next.every((id, i) => old[i] === id) ? old : next;
    });
  }, [active, files.data]);
  useEffect(() => { try { sessionStorage.setItem(storage, JSON.stringify(opened)); } catch { /* Storage is optional. */ } }, [opened]);
  const close = async (id: string) => {
    const element = document.querySelector<HTMLElement>(`[data-file-id="${CSS.escape(id)}"]`);
    if (!await prepare(id, element)) return;
    const next = opened.filter((value) => value !== id);
    setOpened(next);
    if (active === id) {
      const neighbor = next[Math.min(opened.indexOf(id), next.length - 1)];
      navigate(neighbor ? `/files/${neighbor}` : "/files");
    }
  };
  return <nav aria-label="Binary workspaces" className={`${visible ? "flex" : "hidden"} h-full min-w-0 flex-1 items-center gap-1 overflow-x-auto px-1`}>
    {opened.map((id) => {
      const file = files.data?.find((entry) => entry.id === id);
      if (!file) return null;
      const Icon = file.kind === "archive" ? Package : FileCode;
      return <div key={id} className={`group flex h-8 min-w-24 max-w-56 shrink-0 items-center rounded border text-xs ${active === id ? "border-border bg-background text-foreground shadow-sm" : "border-transparent text-muted-foreground hover:bg-accent"}`}>
        <Link to={`/files/${id}`} aria-current={active === id ? "page" : undefined} title={file.source.path ?? file.name} className="flex h-full min-w-0 flex-1 items-center gap-2 rounded-l px-2 outline-none focus-visible:ring-2 focus-visible:ring-ring"><Icon className="size-3.5 shrink-0" /><span className="truncate">{file.name}</span></Link>
        <button type="button" aria-label={`Close ${file.name}`} title="Close workspace" className="mr-1 flex size-5 shrink-0 items-center justify-center rounded opacity-60 hover:bg-muted hover:opacity-100 focus-visible:opacity-100" onClick={() => close(id)}><X className="size-3" /></button>
      </div>;
    })}
    <Link to="/files" aria-label="Open binary library" title="Open binary library" className="flex size-7 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-accent"><Plus className="size-4" /></Link>
  </nav>;
}
