import { control } from "@/lib/workspace";
import { useMemo, useRef, useState, useCallback } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import type { ViewProps } from "@/lib/workspace";
import { Anchor, Code, FileCode, Loader2, Search } from "lucide-react";
import { useVirtualizer } from "@tanstack/react-virtual";

import { useDock } from "@/context/DockContext";
import { useSession, Status } from "@/context/SessionContext";
import { useRepl } from "@/context/useRepl";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { useFruityQuery } from "@/lib/queries";
import {
  objc,
  formatObjCMethod,
  type ObjCHookTarget,
} from "@/lib/codegen/hookjs";

import type { ClassDetail } from "@agent/fruity/modules/classdump";

export interface ClassDetailParams {
  className: string;
}

const METHOD_ROW_HEIGHT = 32;

export function FruityClassDetailTab({
  params,
}: ViewProps<ClassDetailParams>) {
  const { openFilePanel } = useDock();
  const { t } = useTranslation();
  const { fruity, status } = useSession();
  const { appendCode } = useRepl();

  const [showInherited, setShowInherited] = useState(false);
  const [methodSearch, setMethodSearch] = useState("");
  const [selectedMethods, setSelectedMethods] = useState<Set<string>>(
    new Set(),
  );
  const [isHooking, setIsHooking] = useState(false);
  const methodScrollRef = useRef<HTMLDivElement>(null);

  const { data: classInfo, isLoading } = useFruityQuery<ClassDetail>(
    ["classDetail", params.className],
    (api) => api.classdump.inspect(params.className),
  );

  const openClassTab = (className: string) => {
    openFilePanel({
      id: `class_${className}`,
      component: "classDetail",
      title: className,
      params: { className },
    });
  };

  const openDisassemblyTab = useCallback(
    (address: string, methodName: string) => {
      openFilePanel({
        id: `disasm_${address}`,
        component: "disassembly",
        title: methodName,
        params: { address, name: methodName },
      });
    },
    [openFilePanel],
  );

  const openClassDumpTab = useCallback(
    (className: string) => {
      openFilePanel({
        id: `classDump_${className}`,
        component: "classDump",
        title: `${className}.h`,
        params: { className },
      });
    },
    [openFilePanel],
  );

  const ivarEntries = useMemo(() => classInfo?.ivars ?? [], [classInfo]);
  const ownMethodsSet = useMemo(
    () => new Set(classInfo?.ownMethods ?? []),
    [classInfo?.ownMethods],
  );
  const displayedMethods = useMemo(() => {
    if (!classInfo) return [];
    let allMethods = classInfo.methods;
    if (!showInherited) {
      allMethods = allMethods.filter((method) =>
        ownMethodsSet.has(method.name),
      );
    }
    if (methodSearch.trim()) {
      const query = methodSearch.toLowerCase();
      allMethods = allMethods.filter((method) =>
        method.name.toLowerCase().includes(query),
      );
    }
    return allMethods;
  }, [classInfo, showInherited, ownMethodsSet, methodSearch]);

  const methodVirtualizer = useVirtualizer({
    count: displayedMethods.length,
    getScrollElement: () => methodScrollRef.current,
    estimateSize: () => METHOD_ROW_HEIGHT,
  });

  const handleHookMethod = useCallback(
    async (methodName: string) => {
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
    },
    [fruity, status, classInfo, t],
  );

  const handleGenerateCode = useCallback(
    (methodName: string) => {
      if (!classInfo) return;
      const target: ObjCHookTarget = {
        type: "objc",
        cls: classInfo.name,
        sel: methodName,
      };
      const code = objc(target);
      appendCode(code);
    },
    [classInfo, appendCode],
  );

  const handleSelectMethod = useCallback(
    (methodName: string, checked: boolean) => {
      setSelectedMethods((prev) => {
        const next = new Set(prev);
        if (checked) next.add(methodName);
        else next.delete(methodName);
        return next;
      });
    },
    [],
  );

  const handleSelectAll = useCallback(
    (checked: boolean) => {
      if (checked) {
        setSelectedMethods(new Set(displayedMethods.map((m) => m.name)));
      } else {
        setSelectedMethods(new Set());
      }
    },
    [displayedMethods],
  );

  const handleBatchGenerateCode = useCallback(() => {
    if (!classInfo) return;
    const codes: string[] = [];
    for (const methodName of selectedMethods) {
      const target: ObjCHookTarget = {
        type: "objc",
        cls: classInfo.name,
        sel: methodName,
      };
      codes.push(objc(target));
    }
    if (codes.length > 0) appendCode(codes.join("\n"));
  }, [classInfo, selectedMethods, appendCode]);

  const handleBatchHook = useCallback(async () => {
    if (!fruity || status !== Status.Ready || !classInfo) return;
    setIsHooking(true);
    try {
      const result = await fruity.objc.batchSwizzle(
        classInfo.name,
        [...selectedMethods],
      );
      const successCount = result.hooked.length;
      const errorCount = Object.keys(result.errors).length;
      if (errorCount > 0) toast.error(t("hook_failed"), { description: Object.entries(result.errors).map(([sel, message]) => `${sel}: ${message}`).join("\n") });
      if (successCount > 0) {
        control("hooks");
        toast.success(t("hook_added_count", { count: successCount }));
        window.dispatchEvent(new CustomEvent("hooks:refresh"));
        setSelectedMethods((previous) => new Set([...previous].filter((method) => !result.hooked.includes(method))));
      }
    } catch (error) {
      toast.error(t("hook_failed"), { description: String(error) });
    } finally {
      setIsHooking(false);
    }
  }, [fruity, status, classInfo, selectedMethods, t]);

  const selectedCount = selectedMethods.size;

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin mr-2" />
        {t("loading")}
      </div>
    );
  }

  if (!classInfo) {
    return (
      <div className="flex items-center justify-center h-full text-destructive">
        {t("failed_to_load_class")}
      </div>
    );
  }

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden">
      <div className="shrink-0 border-b px-3 py-2 text-sm">
        <div className="flex flex-wrap gap-1 items-center">
          {classInfo.proto.map((cls) => (
            <span key={cls} className="flex items-center">
              <button
                type="button"
                className="text-amber-600 dark:text-amber-400 hover:underline cursor-pointer font-mono"
                onClick={() => openClassTab(cls)}
              >
                {cls}
              </button>
              <span className="mx-1 text-muted-foreground">/</span>
            </span>
          ))}
          <span className="font-mono font-semibold">{classInfo.name}</span>
          <Button className="ml-auto" variant="ghost" size="sm" onClick={() => openClassDumpTab(classInfo.name)}><FileCode className="size-3.5" />{t("class_dump")}</Button>
        </div>
        <div
          className="text-xs text-muted-foreground font-mono mt-0.5 truncate"
          title={classInfo.module}
        >
          {classInfo.module}
        </div>
      </div>

      <div className="flex-1 flex gap-3 min-h-0 overflow-hidden">
        {/* Left: Methods */}
        <section className="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden">
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1">
            <Checkbox
              checked={
                displayedMethods.length > 0 &&
                displayedMethods.every((m) => selectedMethods.has(m.name))
              }
              onCheckedChange={(checked) => handleSelectAll(!!checked)}
              aria-label="Select all"
            />
            <h3 className="text-xs font-medium text-muted-foreground">
              {t("methods")} ({displayedMethods.length})
            </h3>
            {selectedCount > 0 && (
              <span className="text-xs text-muted-foreground">
                {selectedCount} {t("selected")}
              </span>
            )}
            <div className="relative min-w-32 flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                data-search
              placeholder={t("search")}
                value={methodSearch}
                onChange={(e) => setMethodSearch(e.target.value)}
                className="pl-9 h-8 text-sm"
              />
            </div>
            <div className="flex-1" />
            <label className="flex items-center gap-1.5 text-xs cursor-pointer">
              <Switch
                checked={showInherited}
                onCheckedChange={setShowInherited}
              />
              {t("show_inherited")}
            </label>
          </div>

          {displayedMethods.length > 0 ? (
            <div ref={methodScrollRef} className="flex-1 min-h-0 overflow-auto">
              <div style={{ height: methodVirtualizer.getTotalSize(), position: "relative" }}>
                {methodVirtualizer.getVirtualItems().map((vItem) => {
                  const { name: method, types, impl } = displayedMethods[vItem.index];
                  return (
                    <div
                      key={vItem.key}
                      className="absolute left-0 right-0 px-2 hover:bg-muted/50 group flex items-center gap-2"
                      style={{ height: vItem.size, transform: `translateY(${vItem.start}px)` }}
                    >
                      <Checkbox
                        checked={selectedMethods.has(method)}
                        onCheckedChange={(checked) => handleSelectMethod(method, !!checked)}
                        aria-label={`Select ${method}`}
                      />
                      <div className="min-w-0 flex-1 flex items-center gap-2">
                        <span className="font-mono text-xs truncate ml-1" title={method}>
                          {method}
                        </span>
                        <span
                          className="max-w-[35%] font-mono text-muted-foreground truncate text-[11px]"
                          title={types}
                        >
                          {types}
                        </span>
                      </div>
                      <div className="flex items-center gap-0.5 shrink-0">
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-6 w-6 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity"
                          onClick={() => handleHookMethod(method)}
                          disabled={status !== Status.Ready}
                          title={t("hook_add")}
                        >
                          <Anchor className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-6 w-6 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity"
                          onClick={() => handleGenerateCode(method)}
                          title={t("hook_generate_code")}
                        >
                          <Code className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                      <button
                        type="button"
                        className="font-mono text-xs text-primary hover:underline cursor-pointer shrink-0"
                        onClick={() => openDisassemblyTab(impl, method)}
                      >
                        {impl}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="text-sm text-muted-foreground py-4 text-center">
              {t("no_results")}
            </div>
          )}
          {selectedCount > 0 && <div role="toolbar" aria-label="Method actions" className="flex min-h-9 shrink-0 flex-wrap items-center gap-2 border-t bg-background px-3 py-1">
            {selectedCount > 0 && <>
              <span className="text-[11px] tabular-nums text-muted-foreground">{t("selected_count", { count: selectedCount })}</span>
              <div role="group" aria-label="Selected methods" className="ml-auto flex flex-wrap items-center gap-1">
                <Button size="sm" variant="ghost" disabled={isHooking} onClick={() => setSelectedMethods(new Set())}>Clear selection</Button>
                <Button size="sm" variant="ghost" onClick={handleBatchGenerateCode}><Code className="size-3.5" />{t("hook_generate_code")}</Button>
                <Button size="sm" variant="secondary" disabled={status !== Status.Ready || isHooking} onClick={() => void handleBatchHook()}>{isHooking ? <Loader2 className="size-3.5 animate-spin" /> : <Anchor className="size-3.5" />}{t("hook_add")} ({selectedCount})</Button>
              </div>
            </>}
          </div>}
        </section>

        {/* Right: Protocols & Ivars */}
        {(classInfo.protocols.length > 0 || ivarEntries.length > 0) && (
          <aside className="w-48 max-w-[30%] shrink-0 flex flex-col gap-3 overflow-y-auto">
            {classInfo.protocols.length > 0 && (
              <section>
                <h3 className="text-xs font-medium text-muted-foreground mb-1">
                  {t("protocols")} ({classInfo.protocols.length})
                </h3>
                <div className="flex flex-wrap gap-1.5">
                  {classInfo.protocols.map((protocol) => (
                    <span
                      key={protocol}
                      className="text-xs font-mono bg-muted px-2 py-0.5 rounded"
                    >
                      {protocol}
                    </span>
                  ))}
                </div>
              </section>
            )}

            {ivarEntries.length > 0 && (
              <section>
                <h3 className="text-xs font-medium text-muted-foreground mb-1">
                  ivar ({ivarEntries.length})
                </h3>
                <div className="border rounded">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-24">{t("offset")}</TableHead>
                        <TableHead>{t("name")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {ivarEntries.map(({ offset, name }) => (
                        <TableRow key={`${offset}-${name}`}>
                          <TableCell className="font-mono text-xs">
                            {offset}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {name}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              </section>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}
