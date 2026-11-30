import { useMemo, useState } from "react";
import { Braces, Search } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useDock } from "@/context/DockContext";
import { useFruityQuery } from "@/lib/queries";
import { ReflectionHeader } from "@/components/shared/ReflectionHeader";
import type { ViewProps } from "@/lib/workspace";

interface Params {
  name: string;
}

type Section = "methods" | "properties" | "protocols" | "conformers";

export function ObjCProtocolTab({ params }: ViewProps<Params>) {
  const { openFilePanel } = useDock();
  const [section, setSection] = useState<Section>("methods");
  const [search, setSearch] = useState("");
  const detail = useFruityQuery(["protocol", params.name], (api) => api.classdump.inspectProtocol(params.name));
  const rows = useMemo(() => {
    const value = detail.data;
    const query = search.trim().toLowerCase();
    if (!value) return [];
    const source = value[section];
    return source.filter((item) => {
      const text = typeof item === "string" ? item : "displayName" in item ? `${item.displayName} ${item.name}` : `${item.name} ${item.types}`;
      return !query || text.toLowerCase().includes(query);
    });
  }, [detail.data, search, section]);

  if (detail.isPending) return <><ReflectionHeader /><div className="space-y-2 p-4">{Array.from({ length: 14 }).map((_, index) => <Skeleton key={index} className="h-5" style={{ width: `${45 + index * 13 % 50}%` }} />)}</div></>;
  if (detail.error) return <div className="flex h-full flex-col"><ReflectionHeader /><div className="flex flex-1 items-center justify-center p-8 text-xs text-destructive">{detail.error.message}</div></div>;
  if (!detail.data) return null;
  const value = detail.data;
  const counts: Record<Section, number> = { methods: value.methods.length, properties: value.properties.length, protocols: value.protocols.length, conformers: value.conformers.length };

  return <div className="flex h-full min-h-0 flex-col overflow-hidden">
    <ReflectionHeader>
      <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-violet-500/10 text-violet-600 dark:text-violet-300"><Braces className="size-4" /></div>
      <div className="min-w-0 flex-1"><div className="flex items-center gap-2"><h2 className="truncate font-mono text-sm font-semibold">{value.displayName}</h2><Badge variant="outline" className="h-5">Protocol</Badge>{value.swift && <Badge variant="outline" className="h-5">Swift</Badge>}</div><p className="truncate font-mono text-[11px] text-muted-foreground" title={value.name}>{value.name}</p></div>
    </ReflectionHeader>
    <div className="flex min-h-10 shrink-0 items-center gap-2 border-b px-2">
      <Tabs value={section} onValueChange={(next) => { setSection(next as Section); setSearch(""); }}>
        <TabsList variant="line" className="h-10">
          <TabsTrigger value="methods">Methods {counts.methods}</TabsTrigger>
          <TabsTrigger value="properties">Properties {counts.properties}</TabsTrigger>
          <TabsTrigger value="protocols">Adopts {counts.protocols}</TabsTrigger>
          <TabsTrigger value="conformers">Conformers {counts.conformers}</TabsTrigger>
        </TabsList>
      </Tabs>
      <div className="relative ml-auto min-w-40 max-w-80 flex-1"><Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" /><Input data-search aria-label={`Search protocol ${section}`} placeholder={`Search ${section}`} value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-8 text-xs" /></div>
    </div>
    <div className="min-h-0 flex-1 overflow-auto">
      {!rows.length ? <div className="flex h-full items-center justify-center text-xs text-muted-foreground">Nothing discovered</div>
        : section === "methods" ? <table className="w-full text-xs"><thead className="sticky top-0 z-10 bg-background text-left text-[11px] text-muted-foreground"><tr className="border-b"><th className="px-3 py-2 font-normal">Method</th><th className="w-24 px-3 py-2 font-normal">Requirement</th><th className="w-24 px-3 py-2 font-normal">Scope</th><th className="w-48 px-3 py-2 font-normal">Encoding</th></tr></thead><tbody>{(rows as typeof value.methods).map((method, index) => <tr key={`${method.name}-${method.required}-${method.instance}-${index}`} className="border-b border-border/50"><td className="px-3 py-2 font-mono">{method.name}</td><td className="px-3 py-2">{method.required ? "Required" : "Optional"}</td><td className="px-3 py-2">{method.instance ? "Instance" : "Class"}</td><td className="px-3 py-2 font-mono text-muted-foreground">{method.types || "—"}</td></tr>)}</tbody></table>
        : section === "conformers" ? <div>{(rows as typeof value.conformers).map((item) => <button key={item.name} type="button" className="flex w-full items-center gap-2 border-b border-border/50 px-3 py-2 text-left hover:bg-muted/50" onClick={() => openFilePanel({ id: `class_${item.name}`, component: "classDetail", title: item.displayName, params: { className: item.name } })}><span className="min-w-0 flex-1 truncate font-mono text-xs">{item.displayName}</span>{item.swift && <Badge variant="outline" className="h-5 px-1.5 text-[9px]">Swift</Badge>}</button>)}</div>
        : <div>{(rows as string[]).map((name) => section === "protocols" ? <button key={name} type="button" className="block w-full border-b border-border/50 px-3 py-2 text-left font-mono text-xs hover:bg-muted/50" onClick={() => openFilePanel({ id: `protocol_${name}`, component: "protocolDetail", title: name, params: { name } })}>{name}</button> : <div key={name} className="border-b border-border/50 px-3 py-2 font-mono text-xs">{name}</div>)}</div>}
    </div>
  </div>;
}
