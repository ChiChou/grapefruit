import { useTranslation } from "react-i18next";
import { forwardRef, useRef, useImperativeHandle } from "react";
import { ChevronDown, Save, Trash2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { LogViewer, type LogViewerHandle } from "./LogViewer";

interface LogPanelProps {
  downloadUrl: string;
  onClear: () => void;
}

export type { LogViewerHandle };

export const LogPanel = forwardRef<LogViewerHandle, LogPanelProps>(
  ({ downloadUrl, onClear }, ref) => {
    const { t } = useTranslation();
    const logRef = useRef<LogViewerHandle>(null);

    useImperativeHandle(ref, () => ({
      append: (text: string) => logRef.current?.append(text),
      clear: () => logRef.current?.clear(),
      scrollToBottom: () => logRef.current?.scrollToBottom(),
    }));

    return (
      <div className="relative h-full">
        <LogViewer ref={logRef} />
        <div className="absolute bottom-2 right-2 z-10 flex gap-0.5 rounded-md border bg-background/95 p-0.5">
          <Button
            variant="ghost"
            size="icon"
            className="h-7 w-7"
            aria-label={t("scroll_bottom")} title={t("scroll_bottom")} onClick={() => logRef.current?.scrollToBottom()}
          >
            <ChevronDown className="h-4 w-4" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-7 w-7"
            aria-label={t("download")} title={t("download")} nativeButton={false}
            render={<a href={downloadUrl} download />}
          >
            <Save className="h-4 w-4" />
          </Button>
          <Button
            aria-label={t("clear")} title={t("clear")} variant="ghost"
            size="icon"
            className="h-7 w-7"
            onClick={() => {
              logRef.current?.clear();
              onClear();
            }}
          >
            <Trash2 className="h-4 w-4" />
          </Button>
        </div>
      </div>
    );
  },
);

LogPanel.displayName = "LogPanel";
