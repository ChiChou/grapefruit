import { LoadingRows } from "@/components/shared/Loading";
import { useRef, useState, useDeferredValue, useEffect } from "react";
import {
  Search,
  FileCode,
  ChevronRight,
  ChevronDown,
  RefreshCw,
  Loader2,
} from "lucide-react";
import { SiUnity } from "@icons-pack/react-simple-icons";
import { useVirtualizer } from "@tanstack/react-virtual";

import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Spinner } from "@/components/ui/spinner";
import { useDock } from "@/context/DockContext";
import { Platform, useSession } from "@/context/SessionContext";
import { useList } from "@/lib/use-list";
import { Issues } from "@/components/shared/RuntimeInspector";
import { usePlatformQuery } from "@/lib/queries";

const ITEM_HEIGHT = 32;

interface FlatEntry {
  kind: "assembly" | "class";
  assemblyName: string;
  label: string;
  fullName?: string;
}

function formatBytes(s: string): string {
  const n = Number(s);
  if (Number.isNaN(n) || n === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log2(n) / 10), units.length - 1);
  return `${(n / 2 ** (i * 10)).toFixed(1)} ${units[i]}`;
}

export function Il2CppPanel() {
  const { platform, fruity, droid } = useSession();
  const api = platform === Platform.Droid ? droid : fruity;
  const [version, setVersion] = useState("");
  const [configuring, setConfiguring] = useState(false);
  const [configError, setConfigError] = useState<Error | null>(null);
  const { data: il2cppAvailable, isLoading: checkingAvailable } =
    usePlatformQuery(
      ["il2cpp", "available"],
      (api) => api.il2cpp.available(),
    );
  const runtime = usePlatformQuery(
    ["il2cpp", "info"],
    (api) => api.il2cpp.info(),
    { enabled: il2cppAvailable === true, retry: false },
  );

  if (checkingAvailable) {
    return (
      <div className="flex items-center justify-center h-full gap-2 text-muted-foreground">
        <Spinner />
      </div>
    );
  }

  if (il2cppAvailable === false) {
    return (
      <div className="h-full flex flex-col items-center justify-center text-muted-foreground text-sm gap-3 p-6 text-center">
        <SiUnity className="h-10 w-10 opacity-40" />
        <div className="space-y-1">
          <div className="font-medium">IL2CPP not detected</div>
          <div className="text-xs">
            This process does not appear to be a Unity/IL2CPP application.
          </div>
        </div>
      </div>
    );
  }

  if (runtime.error) {
    return (
      <form className="space-y-3 p-3" onSubmit={async (event) => {
        event.preventDefault();
        if (!api || configuring) return;
        setConfiguring(true);
        setConfigError(null);
        try {
          await api.il2cpp.configure(version.trim());
          await runtime.refetch();
        } catch (error) {
          setConfigError(error instanceof Error ? error : new Error(String(error)));
        } finally { setConfiguring(false); }
      }}>
        <Issues error={runtime.error} />
        {runtime.error.message.includes("Unity version") && <>
          <label className="block text-xs" htmlFor="unity-version">Unity version</label>
          <div className="flex gap-2">
            <Input id="unity-version" placeholder="6000.3.5f2" value={version}
              onChange={(event) => setVersion(event.target.value)} disabled={configuring} />
            <Button type="submit" size="sm" disabled={configuring || !version.trim()}>
              {configuring ? <Spinner /> : "Apply"}
            </Button>
          </div>
          <Issues error={configError} />
        </>}
        <Button type="button" size="sm" variant="ghost" disabled={runtime.isFetching || configuring}
          onClick={() => runtime.refetch()}>Retry</Button>
      </form>
    );
  }

  if (!runtime.data) return <LoadingRows />;

  return (
    <Tabs defaultValue="assemblies" className="h-full min-h-0 gap-0">
      <div className="shrink-0 border-b">
        <TabsList variant="line" className="w-full">
          <TabsTrigger value="runtime" className="flex-1">
            Runtime
          </TabsTrigger>
          <TabsTrigger value="assemblies" className="flex-1">
            Assemblies
          </TabsTrigger>
          <TabsTrigger value="threads" className="flex-1">
            Threads
          </TabsTrigger>
        </TabsList>
      </div>

      <TabsContent keepMounted value="runtime" className="flex-1 min-h-0 overflow-auto">
        <RuntimeTab />
      </TabsContent>
      <TabsContent keepMounted
        value="assemblies"
        className="flex-1 min-h-0 flex flex-col overflow-hidden"
      >
        <AssembliesTab />
      </TabsContent>
      <TabsContent keepMounted value="threads" className="flex-1 min-h-0 overflow-auto">
        <ThreadsTab />
      </TabsContent>
    </Tabs>
  );
}

function RuntimeTab() {
  const { data: info, isLoading, refetch, error } = usePlatformQuery(
    ["il2cpp", "info"],
    (api) => api.il2cpp.info(),
  );

  if (isLoading) {
    return (
      <div className="p-3 space-y-2">
        {Array.from({ length: 8 }).map((_, i) => (
          <Skeleton key={i} className="h-5 w-3/4" />
        ))}
      </div>
    );
  }

  if (!info) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground text-sm">
        Unavailable
      </div>
    );
  }

  return (
    <div className="p-3 space-y-4"><Issues error={error} />
      <Section title="Application">
        <InfoRow label="Unity" value={info.unityVersion} />
        <InfoRow label="Module" value={info.moduleName} />
        <InfoRow label="Base" value={info.moduleBase} />
        <InfoRow label="Identifier" value={info.appIdentifier} />
        <InfoRow label="Version" value={info.appVersion} />
        <InfoRow label="Data Path" value={info.appDataPath ?? "N/A"} />
        <InfoRow label="Assemblies" value={String(info.assemblyCount)} />
      </Section>

      <Section
        title="Garbage Collector"
        action={
          <Button
            variant="ghost"
            size="sm"
            className="h-6 w-6" aria-label="Refresh runtime"
            onClick={() =>
              refetch()
            }
          >
            <RefreshCw className="h-3 w-3" />
          </Button>
        }
      >
        <InfoRow label="Heap" value={formatBytes(info.gc.heapSize)} />
        <InfoRow label="Used" value={formatBytes(info.gc.usedHeapSize)} />
        <InfoRow label="Enabled" value={info.gc.isEnabled ? "Yes" : "No"} />
        <InfoRow
          label="Incremental"
          value={info.gc.isIncremental ? "Yes" : "No"}
        />
      </Section>
    </div>
  );
}

function AssembliesTab() {
  const { openFilePanel } = useDock();
  const { platform, fruity, droid } = useSession();
  const api = platform === Platform.Droid ? droid : fruity;
  const [search, setSearch] = useState("");
  const term = useDeferredValue(search.trim().toLowerCase());
  const [expanded, setExpanded] = useState(new Set<string>());
  const [cache, setCache] = useState<Record<string, string[]>>({});
  const [loading, setLoading] = useState(new Set<string>());
  const [errors, setErrors] = useState<Record<string, string>>({});
  const ref = useRef<HTMLDivElement>(null);
  const query = usePlatformQuery(["il2cpp", "assemblies"], (api) => api.il2cpp.assemblies());
  const assemblies = query.data ?? [];
  const index = usePlatformQuery(["il2cpp", "classIndex", assemblies.map((asm) => asm.name).join("|")], async (api) => {
    const pending = [...assemblies], classes: Record<string, string[]> = {}, errors: Record<string, string> = {};
    await Promise.all(Array.from({ length: Math.min(4, pending.length) }, async () => {
      while (pending.length) {
        const asm = pending.shift()!;
        try { classes[asm.name] = await api.il2cpp.classes(asm.name); }
        catch (error) { errors[asm.name] = String(error); }
      }
    }));
    return { classes, errors };
  }, { enabled: !!term && !!assemblies.length, retry: false });
  useEffect(() => { if (index.data) setCache((old) => ({ ...old, ...index.data.classes })); }, [index.data]);
  const all = { ...index.data?.classes, ...cache };
  const load = async (name: string) => {
    if (loading.has(name) || !api) return;
    setLoading((old) => new Set(old).add(name));
    setErrors((old) => { const next = { ...old }; delete next[name]; return next; });
    try { const names = await api.il2cpp.classes(name); setCache((old) => ({ ...old, [name]: names })); }
    catch (error) { setErrors((old) => ({ ...old, [name]: String(error) })); }
    finally { setLoading((old) => { const next = new Set(old); next.delete(name); return next; }); }
  };
  const expand = (name: string, open: boolean) => {
    setExpanded((old) => { const next = new Set(old); if (open) next.add(name); else next.delete(name); return next; });
    if (open && !all[name]) void load(name);
  };
  const entries: FlatEntry[] = [];
  for (const asm of assemblies) {
    const names = all[asm.name] ?? [];
    if (term) {
      if (asm.name.toLowerCase().includes(term)) entries.push({ kind: "assembly", assemblyName: asm.name, label: asm.name });
      for (const fullName of names) if (fullName.toLowerCase().includes(term) || asm.name.toLowerCase().includes(term) && expanded.has(asm.name)) entries.push({ kind: "class", assemblyName: asm.name, label: fullName, fullName });
    } else {
      entries.push({ kind: "assembly", assemblyName: asm.name, label: `${asm.name} · ${asm.classCount}` });
      if (expanded.has(asm.name)) for (const fullName of names) entries.push({ kind: "class", assemblyName: asm.name, label: fullName, fullName });
    }
  }
  const rows = useVirtualizer({ count: entries.length, getScrollElement: () => ref.current, estimateSize: () => ITEM_HEIGHT, overscan: 6 });
  const keys = useList(ref, { count: entries.length, scroll: (i) => rows.scrollToIndex(i) });
  const open = (entry: FlatEntry, dump = false) => openFilePanel({ id: `il2cpp_${dump ? "dump" : "class"}_${entry.assemblyName}_${entry.fullName}`, component: dump ? "il2cppClassDump" : "il2cppClassDetail", title: dump ? `Dump · ${entry.fullName}` : entry.fullName!, params: { assemblyName: entry.assemblyName, fullName: entry.fullName! } });
  return <>
    <div className="flex shrink-0 items-center gap-1 border-b p-2">
      <div className="relative min-w-0 flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label="Search assemblies and classes" placeholder="Search assemblies and classes" value={search} onChange={(event) => { setSearch(event.target.value); ref.current?.scrollTo({ top: 0 }); }} className="h-7 pl-7 text-xs" /></div>
      <Button size="icon-xs" variant="ghost" aria-label="Reload assemblies" title="Reload" disabled={query.isFetching || loading.size > 0 || index.isFetching} onClick={() => { void query.refetch(); if (term) void index.refetch(); else expanded.forEach((name) => void load(name)); }}><RefreshCw /></Button>
    </div>
    <div className="flex shrink-0 items-center gap-2 border-b px-3 py-1 text-[10px] text-muted-foreground">{term ? `${entries.length} results` : `${assemblies.length} assemblies`}{index.isFetching && <span role="status" className="ml-auto inline-flex items-center gap-1"><Loader2 className="size-3 animate-spin" />Indexing classes</span>}</div>
    <Issues error={query.error || index.error} />
    {Object.entries({ ...index.data?.errors, ...errors }).filter(([name]) => !cache[name]).map(([name, error]) => <div key={name} role="alert" className="border-b px-3 py-2 text-xs text-destructive">{name}: {error}<Button variant="ghost" size="xs" onClick={() => void load(name)}>Retry</Button></div>)}
    <div ref={ref} {...keys} role="tree" aria-label="IL2CPP assemblies" className="min-h-0 flex-1 overflow-auto">
      {query.isLoading ? <LoadingRows /> : !entries.length && !index.isFetching ? <p className="p-3 text-xs text-muted-foreground">No results</p> : <div style={{ height: rows.getTotalSize(), position: "relative" }}>
        {rows.getVirtualItems().map((row) => {
          const entry = entries[row.index], branch = entry.kind === "assembly", isOpen = expanded.has(entry.assemblyName);
          return <div key={row.key} role="none" className="group absolute left-0 top-0 flex w-full items-center gap-1 border-b border-border/30 px-2 hover:bg-muted/50 focus-within:bg-muted/50" style={{ height: row.size, transform: `translateY(${row.start}px)`, paddingLeft: branch || term ? 8 : 26 }}>
            <button type="button" role="treeitem" aria-level={branch || term ? 1 : 2} aria-expanded={branch ? isOpen : undefined} aria-busy={branch && loading.has(entry.assemblyName)} data-nav-index={row.index} title={entry.label} className="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs"
              onClick={() => branch ? expand(entry.assemblyName, !isOpen) : open(entry)}
              onKeyDown={(event) => {
                if (event.key === "ArrowRight" && branch) { event.preventDefault(); if (!isOpen) expand(entry.assemblyName, true); else if (entries[row.index + 1]?.kind === "class") ref.current?.querySelector<HTMLElement>(`[data-nav-index="${row.index + 1}"]`)?.focus(); }
                if (event.key === "ArrowLeft") { event.preventDefault(); if (branch) expand(entry.assemblyName, false); else { const parent = entries.findIndex((item) => item.kind === "assembly" && item.assemblyName === entry.assemblyName); if (parent >= 0) { rows.scrollToIndex(parent); requestAnimationFrame(() => ref.current?.querySelector<HTMLElement>(`[data-nav-index="${parent}"]`)?.focus()); } } }
              }}>
              {branch && (loading.has(entry.assemblyName) ? <Loader2 className="size-3.5 shrink-0 animate-spin" /> : isOpen ? <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" /> : <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />)}
              <span className={`truncate ${branch ? "" : "font-mono text-[11px]"}`}>{entry.label}</span>
            </button>
            {!branch && <Button size="icon-xs" variant="ghost" className="opacity-0 group-hover:opacity-100 group-focus-within:opacity-100" aria-label={`Dump C# · ${entry.fullName}`} title="Dump C#" onClick={() => open(entry, true)}><FileCode /></Button>}
          </div>;
        })}
      </div>}
    </div>
  </>;
}

function ThreadsTab() {
  const { data: threads = [], isLoading, refetch, error } = usePlatformQuery(
    ["il2cpp", "threads"],
    (api) => api.il2cpp.threads(),
  );

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full gap-2 text-muted-foreground">
        <Spinner />
      </div>
    );
  }

  return (
    <div><Issues error={error} />
      <div className="flex h-9 items-center border-b px-3">
        <span className="text-xs text-muted-foreground flex-1">
          {threads.length} managed thread{threads.length !== 1 ? "s" : ""}
        </span>
        <Button
          variant="ghost"
          size="sm"
          className="h-6 w-6" aria-label="Refresh managed threads"
          onClick={() =>
            refetch()
          }
        >
          <RefreshCw className="h-3 w-3" />
        </Button>
      </div>
      {threads.length === 0 ? (
        <div className="flex items-center justify-center h-32 text-muted-foreground text-sm">
          No managed threads
        </div>
      ) : (
        <table className="w-full text-xs">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-1.5 text-left font-medium">ID</th>
              <th className="px-4 py-1.5 text-left font-medium">Managed</th>
              <th className="px-4 py-1.5 text-left font-medium">Type</th>
            </tr>
          </thead>
          <tbody>
            {threads.map((t) => (
              <tr
                key={t.id}
                className="border-t border-border hover:bg-accent/30"
              >
                <td className="px-4 py-1.5 font-mono">{t.id}</td>
                <td className="px-4 py-1.5 font-mono">{t.managedId}</td>
                <td className="px-4 py-1.5">
                  {t.isFinalizer ? "Finalizer" : "User"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Section({
  title,
  action,
  children,
}: {
  title: string;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2">
        <h3 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">
          {title}
        </h3>
        {action}
      </div>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center gap-3 py-0.5">
      <span className="text-xs text-muted-foreground w-24 shrink-0">
        {label}
      </span>
      <span className="text-xs font-mono truncate">{value}</span>
    </div>
  );
}
