import { useVirtualizer } from "@tanstack/react-virtual";
import {
  Anchor,
  Binary,
  Braces,
  Check,
  Code,
  Copy,
  FileCode2,
  GitBranch,
  Loader2,
  Search,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useDock } from "@/context/DockContext";
import { Status, type StatusType, useSession } from "@/context/SessionContext";
import { useRepl } from "@/context/useRepl";
import { header, ObjCTypeParser, type ClassDumpInfo } from "@/lib/codegen/header";
import {
  formatObjCMethod,
  objc,
  type ObjCHookTarget,
} from "@/lib/codegen/hookjs";
import { useFruityQuery } from "@/lib/queries";
import { cn } from "@/lib/utils";
import { control, type ViewProps } from "@/lib/workspace";

import type { ClassDetail } from "@agent/fruity/modules/classdump";
import { ClassHeaderCode } from "./FruityClassDumpTab";

export interface ClassDetailParams {
  className: string;
  view?: "members" | "header";
}

type Method = ClassDetail["methods"][number];
type Property = ClassDetail["properties"][string];
type Ivar = ClassDetail["ivars"][number];
type Section = "methods" | "properties" | "ivars" | "protocols";
type Member =
  | { kind: "method"; value: Method }
  | { kind: "property"; name: string; value: Property }
  | { kind: "ivar"; value: Ivar }
  | { kind: "protocol"; name: string };

const METHOD_HEIGHT = 38;

function typeName(encoding?: string) {
  if (!encoding) return "unknown";
  try {
    return ObjCTypeParser.parseType(encoding);
  } catch {
    return encoding;
  }
}

function methodSignature(encoding: string) {
  try {
    return ObjCTypeParser.parse(encoding);
  } catch {
    return undefined;
  }
}

function propertyFlags(property: Property) {
  const flags: string[] = [];
  if ("R" in property) flags.push("readonly");
  if ("C" in property) flags.push("copy");
  if ("&" in property) flags.push("strong");
  if ("W" in property) flags.push("weak");
  if ("N" in property) flags.push("nonatomic");
  if ("D" in property) flags.push("dynamic");
  return flags;
}

function keyOf(member: Member) {
  if (member.kind === "method") return `method:${member.value.name}`;
  if (member.kind === "property") return `property:${member.name}`;
  if (member.kind === "ivar") return `ivar:${member.value.name}`;
  return `protocol:${member.name}`;
}

export function FruityClassDetailTab({ params }: ViewProps<ClassDetailParams>) {
  const { openFilePanel } = useDock();
  const { t } = useTranslation();
  const { fruity, status } = useSession();
  const { appendCode } = useRepl();
  const [view, setView] = useState<"members" | "header">(params.view ?? "members");
  const [section, setSection] = useState<Section>("methods");
  const [showInherited, setShowInherited] = useState(false);
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [member, setMember] = useState<Member>();
  const [isHooking, setIsHooking] = useState(false);
  const methodScrollRef = useRef<HTMLDivElement>(null);

  const { data: classInfo, isLoading } = useFruityQuery<ClassDetail>(
    ["classDetail", params.className],
    (api) => api.classdump.inspect(params.className),
  );

  useEffect(() => {
    setView(params.view ?? "members");
    setSection("methods");
    setSearch("");
    setSelected(new Set());
    setMember(undefined);
  }, [params.className, params.view]);

  const openClass = useCallback((className: string) => {
    openFilePanel({
      id: `class_${className}`,
      component: "classDetail",
      title: className,
      params: { className },
    });
  }, [openFilePanel]);

  const openDisassembly = useCallback((address: string, methodName: string) => {
    openFilePanel({
      id: `disasm_${address}`,
      component: "disassembly",
      title: methodName,
      params: { address, name: methodName },
    });
  }, [openFilePanel]);

  const openClassTree = useCallback(() => {
    if (!classInfo) return;
    openFilePanel({
      id: "classHierarchy",
      component: "classHierarchy",
      title: "Class tree",
      params: { className: classInfo.name },
    });
  }, [classInfo, openFilePanel]);

  const copyHeader = useCallback(() => {
    if (!classInfo) return;
    void navigator.clipboard.writeText(header(classInfo as ClassDumpInfo));
    toast.success(t("copied"));
  }, [classInfo, t]);

  const own = useMemo(() => new Set(classInfo?.ownMethods ?? []), [
    classInfo?.ownMethods,
  ]);
  const query = search.trim().toLowerCase();
  const methods = useMemo(() => {
    if (!classInfo) return [];
    return classInfo.methods.filter((method) =>
      (showInherited || own.has(method.name)) &&
      (!query || method.name.toLowerCase().includes(query) ||
        method.types.toLowerCase().includes(query) ||
        method.impl.toLowerCase().includes(query))
    );
  }, [classInfo, own, query, showInherited]);
  const properties = useMemo(
    () =>
      Object.entries(classInfo?.properties ?? {}).filter(([name, value]) =>
        !query || name.toLowerCase().includes(query) ||
        value.T?.toLowerCase().includes(query)
      ),
    [classInfo?.properties, query],
  );
  const ivars = useMemo(
    () =>
      (classInfo?.ivars ?? []).filter((ivar) =>
        !query || ivar.name.toLowerCase().includes(query) ||
        ivar.type.toLowerCase().includes(query)
      ),
    [classInfo?.ivars, query],
  );
  const protocols = useMemo(
    () =>
      (classInfo?.protocols ?? []).filter((protocol) =>
        !query || protocol.toLowerCase().includes(query)
      ),
    [classInfo?.protocols, query],
  );

  const methodVirtualizer = useVirtualizer({
    count: section === "methods" ? methods.length : 0,
    getScrollElement: () => methodScrollRef.current,
    estimateSize: () => METHOD_HEIGHT,
  });

  const hook = useCallback(async (methodName: string) => {
    if (!fruity || status !== Status.Ready || !classInfo) return;
    try {
      await fruity.objc.swizzle(classInfo.name, methodName);
      control("hooks");
      toast.success(t("hook_added"), {
        description: formatObjCMethod(classInfo.name, methodName),
      });
      window.dispatchEvent(new CustomEvent("hooks:refresh"));
    } catch (error) {
      console.error("Failed to hook method:", error);
      toast.error(t("hook_failed"));
    }
  }, [classInfo, fruity, status, t]);

  const generate = useCallback((methodName: string) => {
    if (!classInfo) return;
    const target: ObjCHookTarget = {
      type: "objc",
      cls: classInfo.name,
      sel: methodName,
    };
    appendCode(objc(target));
  }, [appendCode, classInfo]);

  const selectMethod = useCallback((methodName: string, checked: boolean) => {
    setSelected((previous) => {
      const next = new Set(previous);
      if (checked) next.add(methodName);
      else next.delete(methodName);
      return next;
    });
  }, []);

  const selectAll = useCallback((checked: boolean) => {
    setSelected(
      checked ? new Set(methods.map((method) => method.name)) : new Set(),
    );
  }, [methods]);

  const batchGenerate = useCallback(() => {
    if (!classInfo || selected.size === 0) return;
    appendCode(
      [...selected].map((methodName) =>
        objc({ type: "objc", cls: classInfo.name, sel: methodName })
      ).join("\n"),
    );
  }, [appendCode, classInfo, selected]);

  const batchHook = useCallback(async () => {
    if (!fruity || status !== Status.Ready || !classInfo) return;
    setIsHooking(true);
    try {
      const result = await fruity.objc.batchSwizzle(classInfo.name, [
        ...selected,
      ]);
      if (Object.keys(result.errors).length > 0) {
        toast.error(t("hook_failed"), {
          description: Object.entries(result.errors).map((
            [selector, message],
          ) => `${selector}: ${message}`).join("\n"),
        });
      }
      if (result.hooked.length > 0) {
        control("hooks");
        toast.success(t("hook_added_count", { count: result.hooked.length }));
        window.dispatchEvent(new CustomEvent("hooks:refresh"));
        setSelected((previous) =>
          new Set(
            [...previous].filter((methodName) =>
              !result.hooked.includes(methodName)
            ),
          )
        );
      }
    } catch (error) {
      toast.error(t("hook_failed"), { description: String(error) });
    } finally {
      setIsHooking(false);
    }
  }, [classInfo, fruity, selected, status, t]);

  if (isLoading) {
    return (
      <div className="flex h-full items-center justify-center text-muted-foreground">
        <Loader2 className="mr-2 size-4 animate-spin" />
        {t("loading")}
      </div>
    );
  }
  if (!classInfo) {
    return (
      <div className="flex h-full items-center justify-center text-destructive">
        {t("failed_to_load_class")}
      </div>
    );
  }

  const immediateSuper = classInfo.proto.at(-1);
  const counts = {
    methods: classInfo.methods.length,
    properties: Object.keys(classInfo.properties).length,
    ivars: classInfo.ivars.length,
    protocols: classInfo.protocols.length,
  };
  const selectedCount = selected.size;
  const allVisibleSelected = methods.length > 0 &&
    methods.every((method) => selected.has(method.name));
  const inspect = (next: Member) => setMember(next);
  const activate = (event: React.KeyboardEvent, next: Member) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    inspect(next);
  };

  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden">
      <header className="flex min-h-12 shrink-0 items-center gap-3 border-b px-3 py-2">
        <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-violet-500/10 text-violet-600 dark:text-violet-300">
          <Braces className="size-4" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-baseline gap-2">
            <h2
              className="truncate font-mono text-sm font-semibold"
              title={classInfo.name}
            >
              {classInfo.name}
            </h2>
            {immediateSuper && (
              <>
                <span className="text-xs text-muted-foreground">:</span>
                <button
                  type="button"
                  className="truncate font-mono text-xs text-amber-700 hover:underline dark:text-amber-400"
                  onClick={() => openClass(immediateSuper)}
                >
                  {immediateSuper}
                </button>
              </>
            )}
          </div>
          <div
            className="truncate font-mono text-[11px] text-muted-foreground"
            title={classInfo.module}
          >
            {classInfo.module}
          </div>
        </div>
        <div role="tablist" aria-label="Class view" className="flex items-center rounded-md border p-0.5">
          <Button
            role="tab"
            aria-selected={view === "members"}
            variant={view === "members" ? "secondary" : "ghost"}
            size="sm"
            className="h-7 px-2"
            onClick={() => setView("members")}
          >
            <Braces className="size-3.5" />
            Members
          </Button>
          <Button
            role="tab"
            aria-selected={view === "header"}
            variant={view === "header" ? "secondary" : "ghost"}
            size="sm"
            className="h-7 px-2"
            onClick={() => setView("header")}
          >
            <FileCode2 className="size-3.5" />
            Header
          </Button>
        </div>
        {view === "header" && <Button variant="ghost" size="icon-sm" title={t("copy")} aria-label={`Copy ${classInfo.name} header`} onClick={copyHeader}>
          <Copy className="size-3.5" />
        </Button>}
        <Button variant="ghost" size="sm" onClick={openClassTree}>
          <GitBranch className="size-3.5" />
          Class tree
        </Button>
      </header>

      {view === "header"
        ? <div role="tabpanel" aria-label={`${classInfo.name} header`} className="min-h-0 flex-1"><ClassHeaderCode classInfo={classInfo} /></div>
        : <Tabs
        value={section}
        onValueChange={(value) => {
          setSection(value as Section);
          setSearch("");
          setMember(undefined);
        }}
        className="min-h-0 flex-1 gap-0"
      >
        <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-2">
          <TabsList variant="line" className="h-10">
            <TabsTrigger value="methods">
              {t("methods")} {counts.methods}
            </TabsTrigger>
            <TabsTrigger value="properties">
              {t("properties")} {counts.properties}
            </TabsTrigger>
            <TabsTrigger value="ivars">
              {t("instance_variables")} {counts.ivars}
            </TabsTrigger>
            <TabsTrigger value="protocols">
              {t("protocols")} {counts.protocols}
            </TabsTrigger>
          </TabsList>
          <div className="relative ml-auto min-w-40 max-w-80 flex-1">
            <Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              data-search
              aria-label={t("search_members")}
              placeholder={t("search_members")}
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              className="h-7 pl-8 text-xs"
            />
          </div>
          {section === "methods" && (
            <div
              className="flex items-center rounded-md border p-0.5"
              aria-label={t("method_scope")}
              role="group"
            >
              <Button
                size="sm"
                variant={showInherited ? "ghost" : "secondary"}
                className="h-6 px-2 text-xs"
                aria-pressed={!showInherited}
                onClick={() => setShowInherited(false)}
              >
                {t("own_methods")}
              </Button>
              <Button
                size="sm"
                variant={showInherited ? "secondary" : "ghost"}
                className="h-6 px-2 text-xs"
                aria-pressed={showInherited}
                onClick={() => setShowInherited(true)}
              >
                {t("all_methods")}
              </Button>
            </div>
          )}
        </div>

        <ResizablePanelGroup
          orientation="horizontal"
          autoSaveId="objc-class-detail"
          className="min-h-0 flex-1"
        >
          <ResizablePanel minSize="420px">
            <section
              className="flex h-full min-h-0 flex-col"
              aria-label={section === "ivars" ? t("instance_variables") : t(section)}
            >
              {section === "methods" && (
                <div className="flex h-8 shrink-0 items-center gap-2 border-b px-3 text-[11px] text-muted-foreground">
                  <Checkbox
                    checked={allVisibleSelected}
                    onCheckedChange={(checked) => selectAll(!!checked)}
                    aria-label={t("select_all_methods")}
                  />
                  <span>
                    {methods.length}{" "}
                    {showInherited ? t("visible_methods") : t("own_methods")}
                  </span>
                  <span className="ml-auto">{t("implementation")}</span>
                </div>
              )}

              {section === "methods" && methods.length > 0 && (
                <div
                  ref={methodScrollRef}
                  className="min-h-0 flex-1 overflow-auto"
                >
                  <div
                    className="relative"
                    style={{ height: methodVirtualizer.getTotalSize() }}
                  >
                    {methodVirtualizer.getVirtualItems().map((item) => {
                      const method = methods[item.index];
                      const next: Member = { kind: "method", value: method };
                      const active = member && keyOf(member) === keyOf(next);
                      const prefix = method.name.startsWith("+") ? "+" : "-";
                      const selector = method.name.slice(1).trimStart();
                      return (
                        <div
                          key={item.key}
                          className={cn(
                            "absolute left-0 right-0 flex items-center gap-2 border-b px-3 text-xs hover:bg-muted/60",
                            active && "bg-accent",
                          )}
                          style={{
                            height: item.size,
                            transform: `translateY(${item.start}px)`,
                          }}
                        >
                          <Checkbox
                            checked={selected.has(method.name)}
                            onCheckedChange={(checked) =>
                              selectMethod(method.name, !!checked)}
                            aria-label={`Select ${method.name}`}
                          />
                          <button
                            type="button"
                            aria-label={`${method.name}, ${method.types}`}
                            className="flex min-w-0 flex-1 items-center gap-2 rounded-sm text-left outline-none focus-visible:ring-1 focus-visible:ring-ring"
                            onClick={() => inspect(next)}
                          >
                            <span
                              className={cn(
                                "flex size-5 shrink-0 items-center justify-center rounded font-mono font-semibold",
                                prefix === "+"
                                  ? "bg-sky-500/10 text-sky-700 dark:text-sky-300"
                                  : "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
                              )}
                            >
                              {prefix}
                            </span>
                            <span
                              className="min-w-0 flex-1 truncate font-mono"
                              title={selector}
                            >
                              {selector}
                            </span>
                            {!own.has(method.name) && (
                              <Badge
                                variant="outline"
                                className="h-5 px-1.5 text-[10px]"
                              >
                                {t("inherited")}
                              </Badge>
                            )}
                            <span
                              className="max-w-[28%] truncate font-mono text-[11px] text-muted-foreground"
                              title={method.types}
                            >
                              {method.types}
                            </span>
                          </button>
                          <button
                            type="button"
                            className="w-24 shrink-0 truncate text-right font-mono text-[11px] text-amber-700 hover:underline dark:text-amber-400"
                            onClick={() => openDisassembly(method.impl, method.name)}
                          >
                            {method.impl}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {section === "properties" && properties.length > 0 && (
                <div className="min-h-0 flex-1 overflow-auto">
                  {properties.map(([name, property]) => {
                    const next: Member = {
                      kind: "property",
                      name,
                      value: property,
                    };
                    const active = member && keyOf(member) === keyOf(next);
                    const flags = propertyFlags(property);
                    return (
                      <div
                        key={name}
                        role="button"
                        tabIndex={0}
                        className={cn(
                          "flex h-11 items-center gap-3 border-b px-4 text-xs outline-none hover:bg-muted/60 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                          active && "bg-accent",
                        )}
                        onClick={() => inspect(next)}
                        onKeyDown={(event) => activate(event, next)}
                      >
                        <Braces className="size-4 shrink-0 text-violet-500" />
                        <span className="min-w-0 flex-1 truncate font-mono font-medium">
                          {name}
                        </span>
                        <span
                          className="max-w-[45%] truncate font-mono text-muted-foreground"
                          title={property.T}
                        >
                          {typeName(property.T)}
                        </span>
                        {flags.slice(0, 2).map((flag) => (
                          <Badge
                            key={flag}
                            variant="outline"
                            className="text-[10px]"
                          >
                            {flag}
                          </Badge>
                        ))}
                      </div>
                    );
                  })}
                </div>
              )}

              {section === "ivars" && ivars.length > 0 && (
                <div className="min-h-0 flex-1 overflow-auto">
                  {ivars.map((ivar) => {
                    const next: Member = { kind: "ivar", value: ivar };
                    const active = member && keyOf(member) === keyOf(next);
                    return (
                      <div
                        key={`${ivar.offset}:${ivar.name}`}
                        role="button"
                        tabIndex={0}
                        className={cn(
                          "flex h-11 items-center gap-3 border-b px-4 text-xs outline-none hover:bg-muted/60 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                          active && "bg-accent",
                        )}
                        onClick={() => inspect(next)}
                        onKeyDown={(event) => activate(event, next)}
                      >
                        <Binary className="size-4 shrink-0 text-cyan-500" />
                        <span className="min-w-0 flex-1 truncate font-mono font-medium">
                          {ivar.name}
                        </span>
                        <span
                          className="max-w-[45%] truncate font-mono text-muted-foreground"
                          title={ivar.type}
                        >
                          {typeName(ivar.type)}
                        </span>
                        <span className="w-16 shrink-0 text-right font-mono text-muted-foreground">
                          +0x{ivar.offset.toString(16)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}

              {section === "protocols" && protocols.length > 0 && (
                <div className="min-h-0 flex-1 overflow-auto">
                  {protocols.map((protocol) => {
                    const next: Member = { kind: "protocol", name: protocol };
                    const active = member && keyOf(member) === keyOf(next);
                    return (
                      <div
                        key={protocol}
                        role="button"
                        tabIndex={0}
                        className={cn(
                          "flex h-11 items-center gap-3 border-b px-4 text-xs outline-none hover:bg-muted/60 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                          active && "bg-accent",
                        )}
                        onClick={() => inspect(next)}
                        onKeyDown={(event) => activate(event, next)}
                      >
                        <Check className="size-4 shrink-0 text-emerald-500" />
                        <span className="font-mono font-medium">
                          {protocol}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}

              {((section === "methods" && methods.length === 0) ||
                (section === "properties" && properties.length === 0) ||
                (section === "ivars" && ivars.length === 0) ||
                (section === "protocols" && protocols.length === 0)) && (
                <div className="flex flex-1 items-center justify-center text-sm text-muted-foreground">
                  {t("no_results")}
                </div>
              )}

              {selectedCount > 0 && (
                <div
                  role="toolbar"
                  aria-label={t("method_actions")}
                  className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-t bg-background px-3 py-1"
                >
                  <span className="text-[11px] tabular-nums text-muted-foreground">
                    {t("selected_count", { count: selectedCount })}
                  </span>
                  <div
                    role="group"
                    aria-label="Selected methods"
                    className="ml-auto flex flex-wrap items-center gap-1"
                  >
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={isHooking}
                      onClick={() => setSelected(new Set())}
                    >
                      {t("clear_selection")}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={batchGenerate}>
                      <Code className="size-3.5" />
                      {t("hook_generate_code")}
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={status !== Status.Ready || isHooking}
                      onClick={() => void batchHook()}
                    >
                      {isHooking
                        ? <Loader2 className="size-3.5 animate-spin" />
                        : <Anchor className="size-3.5" />}
                      {t("hook_add")} ({selectedCount})
                    </Button>
                  </div>
                </div>
              )}
            </section>
          </ResizablePanel>

          <ResizableHandle />

          <ResizablePanel
            defaultSize="340px"
            minSize="280px"
            maxSize="45%"
            groupResizeBehavior="preserve-pixel-size"
          >
            <aside
              className="h-full overflow-auto bg-muted/10 p-4"
              aria-label={t("member_inspector")}
            >
              <MemberInspector
                classInfo={classInfo}
                member={member}
                own={own}
                status={status}
                onClass={openClass}
                onHook={hook}
                onGenerate={generate}
                onDisassembly={openDisassembly}
              />
            </aside>
          </ResizablePanel>
        </ResizablePanelGroup>
      </Tabs>}
    </div>
  );
}

function MemberInspector(
  {
    classInfo,
    member,
    own,
    status,
    onClass,
    onHook,
    onGenerate,
    onDisassembly,
  }: {
    classInfo: ClassDetail;
    member?: Member;
    own: Set<string>;
    status: StatusType;
    onClass: (name: string) => void;
    onHook: (name: string) => Promise<void>;
    onGenerate: (name: string) => void;
    onDisassembly: (address: string, name: string) => void;
  },
) {
  const { t } = useTranslation();

  if (!member) {
    return (
      <div className="space-y-5">
        <div>
          <p className="text-xs font-medium text-muted-foreground">
            {t("class_overview")}
          </p>
          <h3 className="mt-1 break-all font-mono text-sm font-semibold">
            {classInfo.name}
          </h3>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <Summary value={classInfo.methods.length} label={t("methods")} />
          <Summary
            value={Object.keys(classInfo.properties).length}
            label={t("properties")}
          />
          <Summary
            value={classInfo.ivars.length}
            label={t("instance_variables")}
          />
          <Summary value={classInfo.protocols.length} label={t("protocols")} />
        </div>
        {classInfo.proto.length > 0 && (
          <section>
            <h4 className="mb-2 text-xs font-medium text-muted-foreground">
              {t("inheritance")}
            </h4>
            <div className="flex flex-col items-start gap-1">
              {classInfo.proto.map((name) => (
                <button
                  key={name}
                  type="button"
                  className="max-w-full truncate font-mono text-xs text-amber-700 hover:underline dark:text-amber-400"
                  onClick={() => onClass(name)}
                >
                  {name}
                </button>
              ))}
              <span className="max-w-full truncate font-mono text-xs font-semibold">
                {classInfo.name}
              </span>
            </div>
          </section>
        )}
        <section>
          <h4 className="mb-1 text-xs font-medium text-muted-foreground">
            {t("module")}
          </h4>
          <p className="break-all font-mono text-[11px] leading-5">
            {classInfo.module}
          </p>
        </section>
      </div>
    );
  }

  if (member.kind === "method") {
    const method = member.value;
    const signature = methodSignature(method.types);
    const prefix = method.name.startsWith("+") ? "+" : "-";
    return (
      <div className="space-y-5">
        <div>
          <div className="mb-2 flex flex-wrap gap-1.5">
            <Badge variant="secondary">
              {prefix === "+" ? t("class_method") : t("instance_method")}
            </Badge>
            <Badge variant="outline">
              {own.has(method.name) ? t("declared_here") : t("inherited")}
            </Badge>
          </div>
          <h3 className="break-all font-mono text-sm font-semibold">
            {method.name}
          </h3>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <Button
            size="sm"
            disabled={status !== Status.Ready}
            onClick={() => void onHook(method.name)}
          >
            <Anchor className="size-3.5" />
            {t("hook_add")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => onGenerate(method.name)}
          >
            <Code className="size-3.5" />
            {t("hook_generate_code")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="col-span-2"
            onClick={() => onDisassembly(method.impl, method.name)}
          >
            <Binary className="size-3.5" />
            {t("open_disassembly")}
          </Button>
        </div>
        {signature && (
          <section className="space-y-2">
            <Detail label={t("returns")} value={signature.ret} />
            <Detail
              label={t("arguments")}
              value={signature.args.slice(2).length > 0
                ? signature.args.slice(2).join(", ")
                : t("none")}
            />
          </section>
        )}
        <section className="space-y-2">
          <Detail label={t("type_encoding")} value={method.types} mono />
          <Detail label={t("implementation")} value={method.impl} mono />
        </section>
      </div>
    );
  }

  if (member.kind === "property") {
    const flags = propertyFlags(member.value);
    return (
      <div className="space-y-5">
        <div>
          <Badge variant="secondary" className="mb-2">{t("property")}</Badge>
          <h3 className="break-all font-mono text-sm font-semibold">
            {member.name}
          </h3>
          <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
            {typeName(member.value.T)}
          </p>
        </div>
        {flags.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {flags.map((flag) => (
              <Badge key={flag} variant="outline">{flag}</Badge>
            ))}
          </div>
        )}
        <section className="space-y-2">
          <Detail
            label={t("type_encoding")}
            value={member.value.T || "unknown"}
            mono
          />
          <Detail
            label={t("attributes")}
            value={Object.keys(member.value).join(", ") || t("none")}
            mono
          />
        </section>
      </div>
    );
  }

  if (member.kind === "ivar") {
    return (
      <div className="space-y-5">
        <div>
          <Badge variant="secondary" className="mb-2">
            {t("instance_variable")}
          </Badge>
          <h3 className="break-all font-mono text-sm font-semibold">
            {member.value.name}
          </h3>
          <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
            {typeName(member.value.type)}
          </p>
        </div>
        <section className="space-y-2">
          <Detail
            label={t("offset")}
            value={`0x${
              member.value.offset.toString(16)
            } (${member.value.offset})`}
            mono
          />
          <Detail label={t("type_encoding")} value={member.value.type} mono />
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <Badge variant="secondary" className="mb-2">{t("protocol")}</Badge>
        <h3 className="break-all font-mono text-sm font-semibold">
          {member.name}
        </h3>
      </div>
      <p className="text-xs leading-5 text-muted-foreground">
        {t("class_conforms_to_protocol", {
          className: classInfo.name,
          protocol: member.name,
        })}
      </p>
    </div>
  );
}

function Summary({ value, label }: { value: number; label: string }) {
  return (
    <div className="rounded-md border bg-background p-2.5">
      <div className="text-lg font-semibold tabular-nums">{value}</div>
      <div className="truncate text-[11px] text-muted-foreground">{label}</div>
    </div>
  );
}

function Detail(
  { label, value, mono = false }: {
    label: string;
    value: string;
    mono?: boolean;
  },
) {
  return (
    <div>
      <div className="text-[11px] text-muted-foreground">{label}</div>
      <div
        className={cn(
          "mt-0.5 break-all text-xs leading-5",
          mono && "font-mono",
        )}
      >
        {value}
      </div>
    </div>
  );
}
