import { Loading } from "@/components/shared/Loading";
import Editor from "@/components/shared/CodeEditor";
import { useCallback, useMemo, type ReactNode } from "react";
import { Copy, FileCode2, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import type { BeforeMount } from "@monaco-editor/react";

import { useTheme } from "@/components/providers/ThemeProvider";
import { Button } from "@/components/ui/button";
import { useFruityQuery } from "@/lib/queries";
import { header, type ClassDumpInfo } from "@/lib/codegen/header";

import type { ClassDetail } from "@agent/fruity/modules/classdump";

const setup: BeforeMount = (monaco) => {
  if (
    !monaco.languages
      .getLanguages()
      .some((language: { id: string }) => language.id === "objective-c")
  ) {
    monaco.languages.register({ id: "objective-c" });
  }
};

export function ClassHeaderCode({
  classInfo,
  compact = false,
}: {
  classInfo: ClassDetail;
  compact?: boolean;
}) {
  const { theme } = useTheme();
  const content = useMemo(
    () => header(classInfo as ClassDumpInfo),
    [classInfo],
  );
  return <Editor
    loading={<Loading className="h-full" />}
    height="100%"
    language="objective-c"
    value={content}
    theme={theme === "dark" ? "vs-dark" : "light"}
    beforeMount={setup}
    options={{
      readOnly: true,
      minimap: { enabled: false },
      scrollBeyondLastLine: false,
      wordWrap: "on",
      fontSize: 13,
      lineNumbers: compact ? "off" : "on",
      folding: true,
      automaticLayout: true,
    }}
  />;
}

export function ClassDumpView({
  className,
  actions,
  compact = false,
}: {
  className: string;
  actions?: ReactNode;
  compact?: boolean;
}) {
  const { t } = useTranslation();

  const { data: classInfo, isLoading, error } = useFruityQuery<ClassDetail>(
    ["classDetail", className],
    (api) => api.classdump.inspect(className),
  );

  const content = useMemo(
    () => (classInfo ? header(classInfo as ClassDumpInfo) : ""),
    [classInfo],
  );

  const handleCopy = useCallback(() => {
    navigator.clipboard.writeText(content);
    toast.success(t("copied"));
  }, [content, t]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin mr-2" />
        {t("loading")}
      </div>
    );
  }

  if (error || !classInfo) {
    return (
      <div role="alert" className="flex h-full items-center justify-center p-4 text-sm text-destructive">
        {error?.message ?? t("failed_to_load_class")}
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex min-h-10 shrink-0 items-center gap-1 border-b px-2 py-1">
        <FileCode2 className="size-3.5 shrink-0 text-muted-foreground" />
        <span className="min-w-0 flex-1 truncate font-mono text-xs" title={`${className}.h`}>
          {className}.h
        </span>
        <Button
          variant="ghost"
          size={compact ? "icon-xs" : "sm"}
          onClick={handleCopy}
          title={t("copy")}
          aria-label={`Copy ${className} header`}
          className={compact ? undefined : "gap-1.5"}
        >
          <Copy className="size-3.5" />
          {!compact && t("copy")}
        </Button>
        {actions}
      </div>
      <div className="flex-1 min-h-0">
        <ClassHeaderCode classInfo={classInfo} compact={compact} />
      </div>
    </div>
  );
}
