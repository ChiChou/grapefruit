import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  RefreshCw,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { Skeleton } from "@/components/ui/skeleton";
import { useFruityQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { useList } from "@/lib/use-list";
import { cn } from "@/lib/utils";
import { index, rows, type Tree } from "@/lib/class-tree";
import type { ViewProps } from "@/lib/workspace";
import { ClassDumpView } from "./FruityClassDumpTab";

const empty: Tree = { names: [], parents: [] };

export function FruityHierarchyTab({ params }: ViewProps<{ className?: string }>) {
  const [filter, setFilter] = useState(params.className ?? "");
  const [expanded, setExpanded] = useState(new Set<number>());
  const [selected, setSelected] = useState<string | undefined>(params.className);
  const { openFilePanel } = useDock();
  const query = useFruityQuery(
    ["class-tree"],
    (api) => api.classdump.inheritance(),
    { retry: false },
  );
  const data = query.data ?? empty;
  const links = useMemo(() => index(data), [data]);
  const visible = useMemo(
    () => rows(data, links, expanded, filter),
    [data, links, expanded, filter],
  );
  const host = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({
    count: visible.rows.length,
    getScrollElement: () => host.current,
    estimateSize: () => 32,
    overscan: 8,
  });
  const keys = useList(host, {
    count: visible.rows.length,
    scroll: (item) => virtual.scrollToIndex(item),
  });
  const toggle = (id: number) =>
    setExpanded((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const openClass = (name: string) =>
    openFilePanel({
      id: `class_${name}`,
      component: "classDetail",
      title: name,
      params: { className: name },
    });
  const selectedName = selected && data.names.includes(selected)
    ? selected
    : undefined;

  useEffect(() => {
    if (!params.className) return;
    setFilter(params.className);
    setSelected(params.className);
  }, [params.className]);

  return <ResizablePanelGroup
    orientation="horizontal"
    autoSaveId="objc-class-tree-split"
    className="h-full min-h-0"
  >
    <ResizablePanel defaultSize={selectedName ? "62%" : "100%"} minSize="25%">
      <div className="flex h-full min-h-0 flex-col">
        <div className="flex shrink-0 items-center gap-2 border-b p-2">
          <Input
            data-search
            aria-label="Filter class tree"
            placeholder="Filter classes"
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
            className="h-8 max-w-sm"
          />
          <span role="status" className="text-xs text-muted-foreground">
            {filter.trim() ? `${visible.matches} matches / ` : ""}
            {data.names.length} classes
          </span>
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label="Refresh class tree"
            disabled={query.isFetching}
            onClick={() => {
              setExpanded(new Set());
              setSelected(undefined);
              void query.refetch();
            }}
          >
            <RefreshCw className={query.isFetching ? "animate-spin" : undefined} />
          </Button>
        </div>
        {query.isPending && <div
          aria-label="Loading class tree"
          className="min-h-0 flex-1 overflow-hidden py-1"
        >
          {Array.from({ length: 18 }, (_, item) => {
            const depth = item === 0 ? 0 : item % 5 === 0 ? 1 : item % 3 === 0 ? 3 : 2;
            return <div
              key={item}
              className="flex h-8 items-center gap-2 border-b border-border/30 px-2"
              style={{ paddingLeft: 8 + depth * 18 }}
            >
              <Skeleton className="size-3.5 shrink-0 rounded-sm" />
              <Skeleton
                className="h-3 max-w-[55%]"
                style={{ width: `${96 + (item * 37) % 190}px` }}
              />
            </div>;
          })}
        </div>}
        {query.error && <p role="alert" className="p-3 text-sm text-destructive">{query.error.message}</p>}
        {!query.isPending && !query.error && !visible.rows.length && <p className="p-3 text-sm text-muted-foreground">No matching classes</p>}
        {!query.isPending && !query.error && visible.rows.length > 0 && <div
          ref={host}
          role="tree"
          aria-label="Objective-C class tree"
          {...keys}
          className="min-h-0 flex-1 overflow-auto"
        >
          <div style={{ height: virtual.getTotalSize(), position: "relative" }}>
            {virtual.getVirtualItems().map((item) => {
              const { id, depth } = visible.rows[item.index];
              const name = data.names[id];
              const branch = links.first[id] !== -1;
              const isOpen = !!filter.trim() || expanded.has(id);
              const active = selectedName === name;
              return <div
                key={id}
                role="treeitem"
                aria-label={name}
                aria-level={depth + 1}
                aria-expanded={branch ? isOpen : undefined}
                aria-selected={active}
                data-nav-index={item.index}
                tabIndex={-1}
                className={cn(
                  "absolute inset-x-0 flex cursor-default items-center gap-1 border-b border-border/40 pr-2 text-sm outline-none hover:bg-accent/50 focus-visible:bg-accent focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring",
                  active && "bg-accent",
                )}
                style={{
                  top: item.start,
                  height: item.size,
                  paddingLeft: 8 + Math.min(depth, 30) * 18,
                }}
                onClick={() => setSelected(name)}
                onKeyDown={(event) => {
                  if (event.key === "ArrowRight" && branch && !isOpen) {
                    event.preventDefault();
                    event.stopPropagation();
                    toggle(id);
                  } else if (event.key === "ArrowLeft" && branch && isOpen && !filter.trim()) {
                    event.preventDefault();
                    event.stopPropagation();
                    toggle(id);
                  } else if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    event.stopPropagation();
                    setSelected(name);
                  }
                }}
              >
                {branch
                  ? <button
                    type="button"
                    tabIndex={-1}
                    aria-label={`${isOpen ? "Collapse" : "Expand"} ${name}`}
                    className="flex size-5 shrink-0 items-center justify-center rounded hover:bg-muted"
                    onClick={(event) => {
                      event.stopPropagation();
                      toggle(id);
                    }}
                  >
                    {isOpen
                      ? <ChevronDown className="size-4" />
                      : <ChevronRight className="size-4" />}
                  </button>
                  : <span className="size-5 shrink-0" />}
                <button
                  type="button"
                  tabIndex={-1}
                  className="min-w-0 flex-1 truncate text-left font-mono"
                  title={`Preview ${name}`}
                  onClick={(event) => {
                    event.stopPropagation();
                    setSelected(name);
                  }}
                >
                  {name}
                </button>
              </div>;
            })}
          </div>
        </div>}
      </div>
    </ResizablePanel>
    {selectedName && <ResizableHandle withHandle />}
    {selectedName && <ResizablePanel defaultSize="38%" minSize="25%" maxSize="75%">
      <aside
        aria-label={`${selectedName} class dump`}
        className="h-full min-w-0 bg-background"
      >
        <ClassDumpView
          className={selectedName}
          compact
          actions={<>
            <Button
              size="icon-sm"
              variant="ghost"
              title="Open class"
              aria-label={`Open class ${selectedName}`}
              onClick={() => openClass(selectedName)}
            >
              <ExternalLink className="size-3.5" />
            </Button>
            <Button
              size="icon-xs"
              variant="ghost"
              title="Close preview"
              aria-label={`Close ${selectedName} class dump`}
              onClick={() => setSelected(undefined)}
            >
              <X className="size-3.5" />
            </Button>
          </>}
        />
      </aside>
    </ResizablePanel>}
  </ResizablePanelGroup>;
}
