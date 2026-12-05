import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowLeft, ArrowRight, Code2, Copy, Search, X } from "lucide-react";
import { toast } from "sonner";
import type { ViewProps } from "@/lib/workspace";
import { useDock } from "@/context/DockContext";
import { useTransfer } from "@/context/TransferContext";
import { useDroidQuery } from "@/lib/queries";
import { useList } from "@/lib/use-list";
import { java, javaBatch } from "@/lib/codegen/hookjs.ts";
import { Loading } from "@/components/shared/Loading";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import type { JavaClassDetail, JavaClassConstants, JavaMethod } from "@agent/droid/modules/classes";

export interface JavaClassDetailParams { className: string; history?: string[]; cursor?: number; separate?: boolean }
type Section = "methods" | "fields" | "metadata";
type Member = { id: string; name: string; type: string; detail: string; category: string; method?: JavaMethod; target?: string; isStatic?: boolean };
const signature = (method: JavaMethod) => `${method.isStatic ? "static " : ""}${method.returnType} ${method.name}(${method.argumentTypes.join(", ")})`;

type State = { section: Section; searches: Record<Section, string>; selected: Set<string>; scroll: number };

export function DroidClassDetailTab({ params }: ViewProps<JavaClassDetailParams>) {
  const cache = useRef(new Map<string, State>());
  const { api } = useDock();
  const move = (cursor: number) => {
    const className = params.history?.[cursor];
    const panel = api?.getPanel("java-class-preview");
    if (!className || !panel) return;
    panel.api.updateParameters({ ...params, className, cursor });
    panel.api.setTitle(className);
  };
  return <ClassDetail key={params.className} name={params.className} cache={cache.current} navigation={!params.separate && <>
    <Button size="icon-xs" variant="ghost" aria-label="Previous class" title="Previous class" disabled={!params.cursor} onClick={() => move(params.cursor! - 1)}><ArrowLeft /></Button>
    <Button size="icon-xs" variant="ghost" aria-label="Next class" title="Next class" disabled={(params.cursor ?? 0) >= (params.history?.length ?? 1) - 1} onClick={() => move(params.cursor! + 1)}><ArrowRight /></Button>
  </>} />;
}

function ClassDetail({ name, cache, navigation }: { name: string; cache: Map<string, State>; navigation: React.ReactNode }) {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const { appendCode } = useTransfer("DroidClassDetailTab");
  const saved = useRef(cache.get(name));
  const [section, setSection] = useState<Section>(saved.current?.section ?? "methods");
  const [searches, setSearches] = useState<Record<Section, string>>(saved.current?.searches ?? { methods: "", fields: "", metadata: "" });
  const [selected, setSelected] = useState(saved.current?.selected ?? new Set<string>());
  const host = useRef<HTMLDivElement>(null);
  const scroll = useRef(saved.current?.scroll ?? 0);
  useLayoutEffect(() => { cache.set(name, { section, searches, selected, scroll: scroll.current }); });
  const search = searches[section];
  const info = useDroidQuery<JavaClassDetail>(["javaClassDetail", name], (api) => api.classes.inspect(name));
  const metadata = useDroidQuery<JavaClassConstants>(["javaClassConstants", name], (api) => api.classes.constants(name), { enabled: section === "metadata" });
  const methods = useMemo<Member[]>(() => (info.data?.methods ?? []).map((method) => ({ id: signature(method), name: method.name, type: method.returnType, detail: method.argumentTypes.join(", "), category: "Method", method, isStatic: method.isStatic })), [info.data]);
  const members = useMemo<Member[]>(() => {
    if (section === "methods") return methods;
    if (section === "fields") return (info.data?.fields ?? []).map((field) => ({ id: field.name, name: field.name, type: field.type, detail: "", category: "Field", isStatic: field.isStatic }));
    const data = metadata.data;
    if (!data) return [];
    return [
      ...data.staticConstants.map((value) => ({ id: `constant:${value.name}`, name: value.name, type: value.type, detail: value.value, category: "Constant" })),
      ...data.innerClasses.map((target) => ({ id: `inner:${target}`, name: target, type: "", detail: "", category: "Inner class", target })),
      ...data.annotations.map((value, index) => ({ id: `annotation:${index}`, name: value.method, type: "", detail: value.annotations.join(", "), category: "Annotation" })),
    ];
  }, [section, methods, info.data, metadata.data]);
  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return term ? members.filter((member) => `${member.name} ${member.type} ${member.detail} ${member.isStatic ? "static" : ""} ${member.category}`.toLowerCase().includes(term)) : members;
  }, [members, search]);
  const chosen = methods.filter((member) => selected.has(member.id));
  const all = filtered.length > 0 && filtered.every((member) => selected.has(member.id));
  const some = filtered.some((member) => selected.has(member.id));
  const virtual = useVirtualizer({ count: filtered.length, getScrollElement: () => host.current, initialOffset: saved.current?.scroll ?? 0, estimateSize: () => 40, getItemKey: (index) => filtered[index].id, overscan: 8 });
  useLayoutEffect(() => { if (!info.isLoading && host.current) host.current.scrollTop = scroll.current; }, [info.isLoading]);
  const keys = useList(host, { count: filtered.length, scroll: (index) => virtual.scrollToIndex(index) });
  const openClass = (className: string) => openFilePanel({ id: `javaclass_${className}`, component: "javaClassDetail", title: className, params: { className } });
  const toggle = (id: string) => setSelected((old) => { const next = new Set(old); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  const selectVisible = (checked: boolean) => setSelected((old) => { const next = new Set(old); for (const member of filtered) { if (checked) next.add(member.id); else next.delete(member.id); } return next; });
  const classLink = (target: string) => <button key={target} type="button" className="max-w-full truncate font-mono text-foreground/80 underline-offset-2 hover:text-primary hover:underline" title={target} onClick={() => openClass(target)}>{target}</button>;

  if (info.isLoading) return <Loading />;
  if (info.error) return <div role="alert" className="space-y-2 p-4 text-xs"><p className="text-destructive">{info.error.message}</p><Button size="xs" variant="outline" onClick={() => void info.refetch()}>Retry</Button></div>;
  if (!info.data) return <p role="status" className="p-4 text-xs text-muted-foreground">{t("no_results")}</p>;
  const cls = info.data;
  const dot = cls.name.lastIndexOf(".");
  const loading = section === "metadata" && metadata.isPending;
  const error = section === "metadata" ? metadata.error : null;
  return <section aria-label={`Java class ${name}`} className="flex h-full min-h-0 flex-col">
    <header className="shrink-0 space-y-1.5 border-b px-3 py-2">
      <div className="flex min-w-0 items-center gap-2">
        {navigation}
        <div className="min-w-0 flex-1 truncate font-mono text-sm" title={cls.name}><span className="text-muted-foreground">{cls.name.slice(0, dot + 1)}</span><span className="font-medium">{cls.name.slice(dot + 1)}</span></div>
        <Button size="icon-xs" variant="ghost" aria-label="Copy class name" title="Copy class name" onClick={() => void navigator.clipboard.writeText(cls.name).catch((error) => toast.error(String(error)))}><Copy className="size-3.5" /></Button>
      </div>
      {(cls.superClass || cls.interfaces.length > 0) && <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground">
        {cls.superClass && <><span>extends</span>{classLink(cls.superClass)}</>}
        {!!cls.interfaces.length && <><span className={cls.superClass ? "ml-2" : ""}>implements</span>{cls.interfaces.map(classLink)}</>}
      </div>}
    </header>
    <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-2 py-1">
      <div role="group" aria-label="Class members" className="flex shrink-0 items-center gap-0.5">
        {(["methods", "fields", "metadata"] as const).map((value) => <Button key={value} size="xs" variant={section === value ? "secondary" : "ghost"} aria-pressed={section === value} onClick={() => { setSection(value); host.current?.scrollTo(0, 0); }}>
          {value === "metadata" ? "Metadata" : t(value)}{value !== "metadata" && <span className="text-[10px] tabular-nums text-muted-foreground">{value === "methods" ? cls.methods.length : cls.fields.length}</span>}
        </Button>)}
      </div>
      <div className="relative ml-auto min-w-36 max-w-80 flex-1"><Search className="absolute left-2 top-1.5 size-3.5 text-muted-foreground" /><Input data-search aria-label="Filter class members" placeholder={t("search")} className="h-7 pl-7 pr-7 text-xs" value={search} onChange={(event) => { setSearches((old) => ({ ...old, [section]: event.target.value })); host.current?.scrollTo(0, 0); }} />{search && <button type="button" aria-label="Clear member filter" className="absolute right-1 top-1 flex size-5 items-center justify-center rounded hover:bg-accent" onClick={() => setSearches((old) => ({ ...old, [section]: "" }))}><X className="size-3" /></button>}</div>
    </div>
    {section === "methods" && <div className="flex h-8 shrink-0 items-center gap-2 border-b px-3 text-[11px] text-muted-foreground">
      <Checkbox aria-label="Select visible methods" checked={all} indeterminate={!all && some} onCheckedChange={(checked) => selectVisible(checked === true)} />
      <span>{chosen.length ? `${chosen.length} selected` : `${filtered.length} methods`}</span>
      {!!chosen.length && <><Button size="xs" variant="ghost" className="ml-auto" onClick={() => setSelected(new Set())}>Clear selection</Button><Button size="xs" variant="outline" onClick={() => appendCode(javaBatch(cls.name, chosen.map((member) => member.method!)))}><Code2 className="size-3" />Generate hooks ({chosen.length})</Button></>}
    </div>}
    <div ref={host} {...keys} onScroll={(event) => { scroll.current = event.currentTarget.scrollTop; cache.set(name, { section, searches, selected, scroll: scroll.current }); }} aria-label="Class member list" className="min-h-0 flex-1 overflow-auto">
      {loading ? <Loading /> : error ? <div role="alert" className="space-y-2 p-3 text-xs"><p className="text-destructive">{error.message}</p><Button size="xs" variant="outline" onClick={() => void metadata.refetch()}>Retry</Button></div> : !filtered.length ? <p role="status" className="p-4 text-center text-xs text-muted-foreground">{t("no_results")}</p> : <div style={{ height: virtual.getTotalSize(), position: "relative" }}>
        {virtual.getVirtualItems().map((item) => {
          const member = filtered[item.index];
          const text = member.method ? signature(member.method) : `${member.type} ${member.name}${member.detail ? ` = ${member.detail}` : ""}`;
          return <div key={item.key} data-nav-index={item.index} tabIndex={-1} className={`group absolute inset-x-0 flex items-center gap-2 border-b border-border/40 px-3 text-xs outline-none hover:bg-muted/40 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring ${member.method && selected.has(member.id) ? "bg-accent/60" : ""}`} style={{ height: item.size, transform: `translateY(${item.start}px)` }}>
            {member.method && <Checkbox data-row-select aria-label={`Select ${signature(member.method)}`} checked={selected.has(member.id)} onCheckedChange={() => toggle(member.id)} />}
            <div className="min-w-0 flex-1 truncate font-mono" title={text}>
              {section === "metadata" && <span className="mr-3 font-sans text-[10px] text-muted-foreground">{member.category}</span>}
              {member.isStatic && <span className="mr-2 text-[10px] text-muted-foreground">static</span>}
              {member.type && <span className="mr-2 text-muted-foreground">{member.type}</span>}
              {member.target ? classLink(member.target) : <span className="text-foreground">{member.name}</span>}
              {member.method ? <span className="text-muted-foreground">({member.detail})</span> : member.detail && <span className="text-muted-foreground"> = <span className="text-foreground/80">{member.detail}</span></span>}
            </div>
            {member.method && <Button data-row-action size="icon-xs" variant="ghost" className="shrink-0 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" aria-label={`Generate hook for ${signature(member.method)}`} title="Generate hook" onClick={() => appendCode(java({ type: "java", cls: cls.name, name: member.method!.name, argumentTypes: member.method!.argumentTypes, returnType: member.method!.returnType }))}><Code2 className="size-3.5" /></Button>}
          </div>;
        })}
      </div>}
    </div>
  </section>;
}
