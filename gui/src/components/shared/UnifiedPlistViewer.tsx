import { Loading } from "@/components/shared/Loading";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Download, Copy, Check, ChevronDown, ChevronUp } from "lucide-react";
import Editor, { loader } from "@monaco-editor/react";
import { useTheme } from "@/components/providers/ThemeProvider";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import PlistTreeView, { type PlistValue } from "./PlistTreeView";

export type { PlistValue };

loader.init().then((monaco) => {
  monaco.languages.register({ id: "xml" });
});

export interface PlistViewParams {
  xml: string;
  value: PlistValue;
  filename?: string;
}

export function PlistView({
  xml,
  value,
  filename = "Info.plist",
}: PlistViewParams) {
  const { t } = useTranslation();
  const { theme } = useTheme();
  const [copied, setCopied] = useState<boolean>(false);
  const [expandAll, setExpandAll] = useState({ open: false, version: 0 });
  const [viewMode, setViewMode] = useState<"tree" | "text">("text");

  const handleDownload = () => {
    const blob = new Blob([xml], { type: "application/xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopy = async () => {
    await navigator.clipboard.writeText(xml);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleExpandAll = () => setExpandAll(old => ({ open: true, version: old.version + 1 }));
  const handleCollapseAll = () => setExpandAll(old => ({ open: false, version: old.version + 1 }));

  return (
    <div className="h-full flex flex-col">
      <div className="flex min-h-9 items-center justify-between gap-2 border-b px-3">
        <Tabs
          value={viewMode}
          onValueChange={(v) => setViewMode(v as "tree" | "text")}
        >
          <TabsList className="w-auto h-7">
            <TabsTrigger value="tree" className="px-2.5 text-xs">
              {t("tree")}
            </TabsTrigger>
            <TabsTrigger value="text" className="px-2.5 text-xs">
              {t("text")}
            </TabsTrigger>
          </TabsList>
        </Tabs>
        <div className="flex items-center gap-1">
          {viewMode === "tree" && (
            <>
              <Button variant="ghost" size="sm" aria-keyshortcuts="Control+Alt+ArrowRight Meta+Alt+ArrowRight" title={`${t("expand_all")} (Ctrl/⌘+Alt+→)`} onClick={handleExpandAll}>
                <ChevronDown className="size-3.5" />
                {t("expand_all")}
              </Button>
              <Button variant="ghost" size="sm" aria-keyshortcuts="Control+Alt+ArrowLeft Meta+Alt+ArrowLeft" title={`${t("collapse_all")} (Ctrl/⌘+Alt+←)`} onClick={handleCollapseAll}>
                <ChevronUp className="size-3.5" />
                {t("collapse_all")}
              </Button>
            </>
          )}
          <Button
            variant="ghost"
            size="sm"
            onClick={handleCopy}
            disabled={!xml}
          >
            {copied ? (
              <Check className="size-3.5 text-green-500" />
            ) : (
              <Copy className="size-3.5" />
            )}
            {t("copy")}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={handleDownload}
            disabled={!xml}
          >
            <Download className="size-3.5" />
            {t("download")}
          </Button>
        </div>
      </div>
      <div className="flex-1 overflow-hidden">
        <Tabs
          value={viewMode}
          onValueChange={(v) => setViewMode(v as "tree" | "text")}
          className="h-full flex flex-col"
        >
          <TabsContent value="tree" className="flex-1 overflow-auto p-4 m-0">
            {value ? (
              <PlistTreeView data={value} expanded={expandAll.open} revision={expandAll.version} />
            ) : (
              <div className="flex items-center justify-center h-full text-muted-foreground">
                {t("no_content")}
              </div>
            )}
          </TabsContent>
          <TabsContent value="text" className="flex-1 m-0">
            {xml ? (
              <Editor loading={<Loading className="h-full" />}
                height="100%"
                language="xml"
                value={xml}
                theme={theme === "dark" ? "vs-dark" : "light"}
                options={{
                  readOnly: true,
                  minimap: { enabled: false },
                  scrollBeyondLastLine: false,
                  wordWrap: "on",
                  fontSize: 13,
                  lineNumbers: "on",
                  folding: true,
                  automaticLayout: true,
                }}
              />
            ) : (
              <div className="flex items-center justify-center h-full text-muted-foreground">
                {t("no_content")}
              </div>
            )}
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
