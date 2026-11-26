import { Loading } from "@/components/shared/Loading";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Search, Loader2, Download, FolderOpen, FileText, PackageOpen } from "lucide-react";
import Editor from "@monaco-editor/react";
import { useVirtualizer } from "@tanstack/react-virtual";

import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from "@/components/ui/resizable";
import { useDroidQuery } from "@/lib/queries";
import { useSession } from "@/context/SessionContext";
import { useTheme } from "@/components/providers/ThemeProvider";

import type { ResourceTree } from "@agent/droid/modules/resources";

const ITEM_HEIGHT = 42;

function ResourceHeader({ name, hexId }: { name: string; hexId: string }) {
  return (
    <div className="flex items-center gap-3 px-4 py-2 border-b border-border bg-muted/30">
      <span className="text-sm font-mono truncate">{name}</span>
      <span className="text-xs font-mono text-muted-foreground">{hexId}</span>
    </div>
  );
}

function ResourceContent({
  category,
  name,
  hexId,
}: {
  category: string;
  name: string;
  hexId: string;
}) {
  const { t } = useTranslation();
  const { device, pid } = useSession();
  const { theme } = useTheme();

  const isRaw = category === "raw";
  const isXml = category === "xml";

  const {
    data: value,
    isLoading,
    error,
  } = useDroidQuery<string>(
    ["resourceGet", category, name],
    (api) => api.resources.get(category, name),
    { enabled: !isRaw },
  );

  if (isRaw) {
    const downloadUrl = `/api/resource/${device}/${pid}?type=${encodeURIComponent(category)}&name=${encodeURIComponent(name)}`;
    return (
      <div className="h-full flex flex-col items-center justify-center gap-4 p-4">
        <Download className="h-10 w-10 text-muted-foreground" />
        <p className="text-sm text-muted-foreground">
          Raw resource <span className="font-mono">{name}</span> cannot be displayed inline.
        </p>
        <a
          href={downloadUrl}
          download={name}
          className="inline-flex items-center px-4 py-2 text-sm font-medium rounded-md bg-primary text-primary-foreground hover:bg-primary/90"
        >
          {t("download")}
        </a>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="h-full flex items-center justify-center text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin mr-2" />
        {t("loading")}...
      </div>
    );
  }

  if (error) {
    return (
      <div className="h-full p-4">
        <div className="text-sm text-destructive">
          {(error as Error).message}
        </div>
      </div>
    );
  }

  if (isXml && value) {
    return (
      <div className="h-full flex flex-col">
        <ResourceHeader name={name} hexId={hexId} />
        <div className="flex-1 min-h-0">
          <Editor loading={<Loading className="h-full" />}
            height="100%"
            language="xml"
            value={value}
            theme={theme === "dark" ? "vs-dark" : "light"}
            options={{
              readOnly: true,
              domReadOnly: true,
              minimap: { enabled: false },
              scrollBeyondLastLine: false,
              wordWrap: "on",
              fontSize: 13,
              lineNumbers: "off",
              folding: true,
              automaticLayout: true,
              renderLineHighlight: "none",
              overviewRulerLanes: 0,
              hideCursorInOverviewRuler: true,
              overviewRulerBorder: false,
              scrollbar: { verticalScrollbarSize: 8, horizontalScrollbarSize: 8 },
              glyphMargin: false,
              lineDecorationsWidth: 0,
              lineNumbersMinChars: 0,
            }}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      <ResourceHeader name={name} hexId={hexId} />
      <div className="flex-1 overflow-auto">
        <pre className="p-4 text-sm font-mono whitespace-pre-wrap break-all">
          {value}
        </pre>
      </div>
    </div>
  );
}

export function DroidResourcesTab() {
  const { t } = useTranslation();
  const [selectedCategory, setSelectedCategory] = useState<string | null>(null);
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [categorySearch, setCategorySearch] = useState("");
  const [nameSearch, setNameSearch] = useState("");
  const catScrollRef = useRef<HTMLDivElement>(null);
  const nameScrollRef = useRef<HTMLDivElement>(null);

  const {
    data: tree,
    isLoading,
    error,
  } = useDroidQuery<ResourceTree>(
    ["resourceList"],
    (api) => api.resources.list(),
  );

  const categories = useMemo(() => {
    if (!tree) return [];
    return Object.entries(tree)
      .map(([name, entries]) => ({ name, count: entries.length }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [tree]);

  const filteredCategories = useMemo(() => {
    if (!categorySearch.trim()) return categories;
    const q = categorySearch.toLowerCase();
    return categories.filter((c) => c.name.toLowerCase().includes(q));
  }, [categories, categorySearch]);

  const entries = useMemo(() => {
    if (!tree || !selectedCategory) return [];
    return tree[selectedCategory] ?? [];
  }, [tree, selectedCategory]);

  const filteredEntries = useMemo(() => {
    if (!nameSearch.trim()) return entries;
    const q = nameSearch.toLowerCase();
    return entries.filter(
      (e) => e.name.toLowerCase().includes(q) || e.id.toLowerCase().includes(q),
    );
  }, [entries, nameSearch]);

  // Auto-select first entry when category changes
  useEffect(() => {
    if (entries.length > 0) {
      setSelectedName(entries[0].name);
    }
  }, [entries]);

  const catVirtualizer = useVirtualizer({
    count: filteredCategories.length,
    getScrollElement: () => catScrollRef.current,
    estimateSize: () => ITEM_HEIGHT,
  });

  const nameVirtualizer = useVirtualizer({
    count: filteredEntries.length,
    getScrollElement: () => nameScrollRef.current,
    estimateSize: () => ITEM_HEIGHT,
  });

  const handleSelectCategory = (name: string) => {
    setSelectedCategory(name);
    setSelectedName(null);
    setNameSearch("");
  };

  if (isLoading) {
    return (
      <div className="h-full flex items-center justify-center text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin mr-2" />
        {t("loading")}...
      </div>
    );
  }

  if (error) {
    return (
      <div className="h-full flex flex-col items-center justify-center gap-3 p-8 text-center">
        <PackageOpen className="h-10 w-10 text-muted-foreground" />
        <p className="text-sm text-destructive max-w-lg">
          {(error as Error).message}
        </p>
      </div>
    );
  }

  if (categories.length === 0) {
    return (
      <div className="h-full flex flex-col items-center justify-center gap-3 p-8">
        <PackageOpen className="h-10 w-10 text-muted-foreground" />
        <p className="text-sm text-muted-foreground">No resources found</p>
      </div>
    );
  }

  return (
    <ResizablePanelGroup
      orientation="horizontal"
      className="h-full"
      autoSaveId="droid-resources-tab"
    >
      {/* Categories panel */}
      <ResizablePanel defaultSize="20%" minSize="12%">
        <div className="h-full flex flex-col">
          <div className="p-2 border-b border-border space-y-1">
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
              <Input
                data-search
              placeholder={t("search")}
                value={categorySearch}
                onChange={(e) => setCategorySearch(e.target.value)}
                className="pl-8 h-8 text-xs"
              />
            </div>
            <div className="text-[10px] text-muted-foreground px-1">
              {filteredCategories.length} / {categories.length}
            </div>
          </div>
          <div ref={catScrollRef} className="flex-1 min-h-0 overflow-auto">
            {filteredCategories.length === 0 ? (
              <div className="flex items-center justify-center h-full text-sm text-muted-foreground">
                No match
              </div>
            ) : (
              <div style={{ height: catVirtualizer.getTotalSize(), position: "relative" }}>
                {catVirtualizer.getVirtualItems().map((vItem) => {
                  const item = filteredCategories[vItem.index];
                  const isSelected = item.name === selectedCategory;
                  return (
                    <button
                      key={vItem.key}
                      type="button"
                      className={`absolute left-0 right-0 w-full text-left px-4 py-2 border-b border-border hover:bg-accent ${isSelected ? "bg-accent" : ""}`}
                      style={{ height: vItem.size, transform: `translateY(${vItem.start}px)` }}
                      onClick={() => handleSelectCategory(item.name)}
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2 min-w-0">
                          <FolderOpen className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                          <span className="text-sm font-mono truncate">{item.name}</span>
                        </div>
                        <Badge variant="secondary" className="text-[10px] px-1.5 py-0 shrink-0 ml-2">
                          {item.count}
                        </Badge>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </ResizablePanel>

      <ResizableHandle withHandle />

      {/* Names panel */}
      <ResizablePanel defaultSize="30%" minSize="15%">
        <div className="h-full flex flex-col">
          {selectedCategory ? (
            <>
              <div className="p-2 border-b border-border space-y-1">
                <div className="relative">
                  <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
                  <Input
                    data-search
              placeholder={t("search")}
                    value={nameSearch}
                    onChange={(e) => setNameSearch(e.target.value)}
                    className="pl-8 h-8 text-xs"
                  />
                </div>
                <div className="text-[10px] text-muted-foreground px-1">
                  {filteredEntries.length} / {entries.length}
                </div>
              </div>
              <div ref={nameScrollRef} className="flex-1 min-h-0 overflow-auto">
                {filteredEntries.length === 0 ? (
                  <div className="flex items-center justify-center h-full text-sm text-muted-foreground">
                    No resources
                  </div>
                ) : (
                  <div style={{ height: nameVirtualizer.getTotalSize(), position: "relative" }}>
                    {nameVirtualizer.getVirtualItems().map((vItem) => {
                      const item = filteredEntries[vItem.index];
                      const isSelected = item.name === selectedName;
                      return (
                        <button
                          key={vItem.key}
                          type="button"
                          className={`absolute left-0 right-0 w-full text-left px-4 py-2 border-b border-border hover:bg-accent ${isSelected ? "bg-accent" : ""}`}
                          style={{ height: vItem.size, transform: `translateY(${vItem.start}px)` }}
                          onClick={() => setSelectedName(item.name)}
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <FileText className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                            <div className="min-w-0 flex-1">
                              <div className="text-sm font-mono truncate">{item.name}</div>
                              <div className="text-[10px] text-muted-foreground font-mono">{item.id}</div>
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </>
          ) : (
            <div className="flex items-center justify-center h-full text-sm text-muted-foreground">
              Select a category
            </div>
          )}
        </div>
      </ResizablePanel>

      <ResizableHandle withHandle />

      {/* Content panel */}
      <ResizablePanel minSize="20%">
        {selectedCategory && selectedName ? (
          <ResourceContent
            category={selectedCategory}
            name={selectedName}
            hexId={entries.find((e) => e.name === selectedName)?.id ?? ""}
          />
        ) : (
          <div className="flex items-center justify-center h-full text-sm text-muted-foreground">
            Select a resource to view
          </div>
        )}
      </ResizablePanel>
    </ResizablePanelGroup>
  );
}
