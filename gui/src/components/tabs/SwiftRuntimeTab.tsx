import { useMemo, useState } from "react";
import { Braces, Code2, Search, Unplug } from "lucide-react";
import { toast } from "sonner";

import { download } from "@/components/files/data";
import { filename, snapshot } from "@/lib/swift-export";
import { SwiftHookDialog } from "@/components/shared/SwiftHookDialog";
import { ReflectionHeader } from "@/components/shared/ReflectionHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useDock } from "@/context/DockContext";
import { control, type ViewProps } from "@/lib/workspace";
import { useFruityMutation, useFruityQuery, useQueryClient } from "@/lib/queries";
import { cn } from "@/lib/utils";

import type { SwiftHookPrototype, SwiftMethod } from "@agent/fruity/modules/swift";

interface SwiftParams {
  typeId: string;
}

type Section = "fields" | "conformances" | "functions";

function LoadingRows() {
  return <div className="space-y-2 p-4">{Array.from({ length: 14 }).map((_, index) => <Skeleton key={index} className="h-5" style={{ width: `${45 + index * 13 % 50}%` }} />)}</div>;
}

export function SwiftRuntimeTab({ params }: ViewProps<SwiftParams>) {
  const { openFilePanel } = useDock();
  const client = useQueryClient();
  const [section, setSection] = useState<Section>("fields");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<SwiftMethod>();
  const [hookMethod, setHookMethod] = useState<SwiftMethod | null>(null);
  const detail = useFruityQuery(["swift", "detail", params.typeId], (api) => api.swift.inspect(params.typeId), { enabled: !!params.typeId });
  const hooked = useFruityQuery(["swift", "hooks"], (api) => api.swift.hooked());
  const hook = useFruityMutation((api, value: { method: SwiftMethod; prototype: SwiftHookPrototype }) => api.swift.hook(value.method.address, value.method.name, value.prototype));
  const unhook = useFruityMutation((api, address: string) => api.swift.unhook(address));
  const resolve = useFruityMutation((api, name: string) => api.swift.list("__global__").then((types) => types.filter((item) => item.name === name || `${item.module}.${item.name}` === name)));
  const follow = (name: string) => resolve.mutate(name, { onSuccess: (types) => {
    if (types.length === 1) {
      const item = types[0];
      openFilePanel({ id: `swift:${item.id}`, component: "swiftRuntime", title: item.name, params: { typeId: item.id } });
    } else toast.info(types.length ? "Multiple types share this name. Search the runtime to choose one." : "No matching runtime descriptor was discovered.");
  }, onError: (error) => toast.error(error.message) });
  const activeHooks = new Set(hooked.data ?? []);

  const filtered = useMemo(() => {
    const value = detail.data;
    const query = search.trim().toLowerCase();
    if (!value) return [];
    if (section === "fields") return value.fields.filter((item) => !query || `${item.name} ${item.type ?? ""}`.toLowerCase().includes(query));
    if (section === "conformances") return value.conformances.filter((item) => !query || item.toLowerCase().includes(query));
    return value.methods.filter((item) => !query || `${item.name} ${item.address} ${item.kind}`.toLowerCase().includes(query));
  }, [detail.data, search, section]);

  if (detail.isPending) return <><ReflectionHeader /><LoadingRows /></>;
  if (detail.error) return <div className="flex h-full flex-col"><ReflectionHeader /><div className="flex flex-1 items-center justify-center p-8"><div className="max-w-xl space-y-2"><h2 className="text-sm font-medium">Swift type unavailable</h2><p role="alert" className="break-words font-mono text-xs text-destructive">{detail.error.message}</p><p className="text-xs text-muted-foreground">The target remains attached. No hooks were installed.</p></div></div></div>;
  if (!detail.data) return null;

  const value = detail.data;
  const counts: Record<Section, number> = { fields: value.fields.length, conformances: value.conformances.length, functions: value.methods.length };
  const remove = (method: SwiftMethod) => unhook.mutate(method.address, { onSuccess: () => {
    void client.invalidateQueries({ queryKey: ["fruity", "swift", "hooks"] });
    toast.success("Swift hook removed");
  }, onError: (error) => toast.error("Unable to remove Swift hook", { description: error.message }) });

  return <div className="flex h-full min-h-0 flex-col overflow-hidden">
    <ReflectionHeader>
      <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-orange-500/10 text-orange-600 dark:text-orange-300"><Braces className="size-4" /></div>
      <div className="min-w-0 flex-1">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="truncate font-mono text-sm font-semibold" title={`${value.module}.${value.name}`}>{value.name}</h2>
          <Badge variant="outline" className="h-5 capitalize">{value.kind}</Badge>
          {value.generic && <Badge variant="outline" className="h-5">generic</Badge>}
        </div>
        <div className="flex min-w-0 gap-2 font-mono text-[11px] text-muted-foreground"><button className="truncate hover:text-primary" title={value.modulePath} onClick={() => openFilePanel({ id: `module:${value.modulePath}`, component: "moduleRuntime", title: value.module, params: { path: value.modulePath } })}>{value.module}</button><span className="shrink-0">{value.descriptor}</span></div>
      </div>
      <Button variant="outline" size="sm" className="h-7" title="Save all members without runtime addresses" onClick={() => download(JSON.stringify(snapshot(value), null, 2), filename(value))}>Export JSON</Button>
      {value.objcClass && <Button variant="secondary" size="sm" className="h-7" onClick={() => openFilePanel({ id: `class_${value.objcClass}`, component: "classDetail", title: value.name, params: { className: value.objcClass } })}><Braces className="size-3.5" />Objective-C</Button>}
      {value.objcProtocol && <Button variant="secondary" size="sm" className="h-7" onClick={() => openFilePanel({ id: `protocol_${value.objcProtocol}`, component: "protocolDetail", title: value.name, params: { name: value.objcProtocol } })}><Braces className="size-3.5" />Objective-C</Button>}
    </ReflectionHeader>

    <div className="flex min-h-10 shrink-0 items-center gap-2 border-b px-2">
      <Tabs value={section} onValueChange={(next) => { setSection(next as Section); setSearch(""); setSelected(undefined); }}>
        <TabsList variant="line" className="h-10">
          <TabsTrigger value="fields">Fields {counts.fields}</TabsTrigger>
          <TabsTrigger value="conformances">Conformances {counts.conformances}</TabsTrigger>
          <TabsTrigger value="functions">Functions {counts.functions}</TabsTrigger>
        </TabsList>
      </Tabs>
      <div className="relative ml-auto min-w-40 max-w-80 flex-1"><Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" /><Input data-search aria-label={`Search Swift ${section}`} placeholder={`Search ${section}`} value={search} onChange={(event) => setSearch(event.target.value)} className="h-7 pl-8 text-xs" /></div>
    </div>

    <ResizablePanelGroup orientation="horizontal" autoSaveId="swift-type-detail" className="min-h-0 flex-1">
      <ResizablePanel minSize="380px">
        <div className="h-full min-h-0 overflow-auto">
          {filtered.length === 0 ? <Empty /> : section === "fields" ? <table className="w-full text-xs"><thead className="sticky top-0 z-10 bg-background text-left text-[11px] text-muted-foreground"><tr className="border-b"><th className="px-3 py-2 font-normal">Name</th><th className="px-3 py-2 font-normal">Type</th><th className="w-20 px-3 py-2 font-normal">Storage</th></tr></thead><tbody>{(filtered as typeof value.fields).map((field, index) => <tr key={`${field.name}-${index}`} className="border-b border-border/50"><td className="px-3 py-2 font-mono">{field.name}</td><td className="px-3 py-2 font-mono text-muted-foreground">{field.type ?? "Unknown"}</td><td className="px-3 py-2 text-muted-foreground">{field.mutable === undefined ? "" : field.mutable ? "var" : "let"}</td></tr>)}</tbody></table>
            : section === "conformances" ? <div>{(filtered as string[]).map((name) => <button key={name} type="button" disabled={resolve.isPending} onClick={() => follow(name)} className="block w-full border-b border-border/50 px-3 py-2 text-left font-mono text-xs hover:bg-muted/50">{name}</button>)}</div>
            : <div>{(filtered as SwiftMethod[]).map((item) => <button key={item.address} type="button" className={cn("flex w-full items-center gap-3 border-b border-border/50 px-3 py-2 text-left hover:bg-muted/50", selected?.address === item.address && "bg-accent")} onClick={() => setSelected(item)}><span className="min-w-0 flex-1"><span className="block truncate font-mono text-xs" title={item.name}>{item.name}</span><span className="block text-[10px] text-muted-foreground">{item.kind}{item.prototype ? " · signature available" : ""}</span></span><span className="shrink-0 font-mono text-[11px] text-muted-foreground">{item.address}</span>{activeHooks.has(item.address) && <span className="size-1.5 rounded-full bg-emerald-500" title="Hooked" />}</button>)}</div>}
        </div>
      </ResizablePanel>
      {section === "functions" && selected && <><ResizableHandle withHandle /><ResizablePanel defaultSize="320px" minSize="260px" maxSize="45%"><MethodInspector method={selected} active={activeHooks.has(selected.address)} remove={() => remove(selected)} hook={() => setHookMethod(selected)} /></ResizablePanel></>}
    </ResizablePanelGroup>

    <SwiftHookDialog method={hookMethod} open={!!hookMethod} onOpenChange={(open) => { if (!open) setHookMethod(null); }} confirm={(prototype) => hookMethod && hook.mutate({ method: hookMethod, prototype }, { onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["fruity", "swift", "hooks"] });
      control("hooks");
      setHookMethod(null);
      toast.success("Swift hook added");
    }, onError: (error) => toast.error("Swift hook failed", { description: error.message }) })} />
  </div>;
}

function MethodInspector({ method, active, hook, remove }: { method: SwiftMethod; active: boolean; hook: () => void; remove: () => void }) {
  return <aside className="flex h-full min-h-0 flex-col overflow-auto p-4">
    <p className="break-all font-mono text-xs font-medium">{method.name}</p>
    <dl className="mt-4 grid grid-cols-[5rem_1fr] gap-x-3 gap-y-2 text-xs"><dt className="text-muted-foreground">Kind</dt><dd>{method.kind}</dd><dt className="text-muted-foreground">Address</dt><dd className="font-mono">{method.address}</dd><dt className="text-muted-foreground">Prototype</dt><dd className="font-mono">{method.prototype ? `(${method.prototype.args.join(", ")}) → ${method.prototype.returns}` : "Explicit ABI required"}</dd></dl>
    <div className="mt-auto pt-4">{active ? <Button variant="secondary" className="w-full" onClick={remove}><Unplug />Remove hook</Button> : <Button className="w-full" onClick={hook}><Code2 />Hook function</Button>}</div>
  </aside>;
}

function Empty() {
  return <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">Nothing discovered</div>;
}
