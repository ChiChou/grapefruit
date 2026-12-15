import { WorkspaceActions } from "./WorkspaceActions";
import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";
import { useMutation } from "@tanstack/react-query";
import {
  Smartphone,
  RefreshCw,
  XCircle,
  Unplug,
  Circle,
  Loader2,
  CircleAlert,
  Pause,
} from "lucide-react";

import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { FruityDevicePanel } from "../panels/FruityDevicePanel";
import { DroidDevicePanel } from "../panels/DroidDevicePanel";

import { activity, Status, useSession } from "@/context/SessionContext";

export function StatusBar() {
  const { t } = useTranslation();
  const { status, lifecycle, device, pid, platform } = useSession();
  const navigate = useNavigate();
  const current = activity(status, lifecycle);
  const [deviceOpen, setDeviceOpen] = useState(false);
  const [deviceMounted, setDeviceMounted] = useState(false);
  useEffect(() => {
    const open = (event: Event) => {
      if ((event as CustomEvent<string>).detail === "device") { setDeviceMounted(true); setDeviceOpen(true); }
    };
    window.addEventListener("workspace:control", open);
    return () => window.removeEventListener("workspace:control", open);
  }, []);
  const getStatusClass = () => {
    switch (current) {
      case Status.Ready:
        return "text-emerald-600 dark:text-emerald-400";
      case "suspended":
      case "inactive":
      case Status.Disconnected:
        return "text-orange-600 dark:text-orange-400";
      case Status.Connecting:
      default:
        return "text-muted-foreground";
    }
  };

  const getStatusIcon = () => {
    switch (current) {
      case Status.Ready:
        return <Circle className="h-2.5 w-2.5 fill-current" />;
      case "suspended":
      case "inactive":
        return <Pause className="h-3 w-3" />;
      case Status.Disconnected:
        return <CircleAlert className="h-3.5 w-3.5" />;
      case Status.Connecting:
      default:
        return <Loader2 className="h-3.5 w-3.5 animate-spin" />;
    }
  };

  const handleReloadPage = () => {
    window.location.reload();
  };

  const killProcessMutation = useMutation({
    mutationFn: async () => {
      const res = await fetch(`/api/device/${encodeURIComponent(device!)}/kill/${pid}`, {
        method: "POST",
      });
      if (!res.ok) throw new Error("Failed to kill process");
    },
    onSuccess: () => {
      navigate(`/list/${encodeURIComponent(device!)}/apps`);
    },
  });

  const handleKillProcess = () => {
    if (!device || !pid) return;
    killProcessMutation.mutate();
  };

  const handleDetach = () => {
    if (device) {
      navigate(`/list/${encodeURIComponent(device)}/apps`);
    }
  };

  const container = document.getElementById("workspace-status");
  if (!container) return null;
  return createPortal(
    <footer
      className="native-chrome flex h-6 shrink-0 items-center justify-between bg-sidebar px-2 text-[11px] text-muted-foreground"
    >
      <div className="flex items-center gap-1">
        <DropdownMenu>
          <DropdownMenuTrigger
            render={
              <button
                type="button"
                className="flex h-5 items-center gap-1.5 rounded px-1 text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
              />
            }
          >
            <span className={getStatusClass()}>{getStatusIcon()}</span>
            <span aria-live="polite">{t(current === Status.Ready ? "connected" : current)}</span>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start">
            <DropdownMenuItem onClick={handleReloadPage}>
              <RefreshCw className="w-4 h-4 mr-2" />
              {t("reload_page")}
            </DropdownMenuItem>
            <DropdownMenuItem
              onClick={handleKillProcess}
              disabled={status !== Status.Ready}
            >
              <XCircle className="w-4 h-4 mr-2" />
              {t("kill_process")}
            </DropdownMenuItem>
            <DropdownMenuItem onClick={handleDetach}>
              <Unplug className="w-4 h-4 mr-2" />
              {t("detach")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        {status === Status.Disconnected && (
          <button
            type="button"
            onClick={handleReloadPage}
            className="flex h-5 items-center gap-1 rounded px-1 text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <RefreshCw className="w-3 h-3" />
            {t("reload")}
          </button>
        )}
      </div>
      <div className="ml-auto mr-3 h-6"><WorkspaceActions /></div>
      <div className="flex items-center gap-3 px-1">
        {platform && <Popover open={deviceOpen} onOpenChange={(open) => { setDeviceOpen(open); if (open) setDeviceMounted(true); }}>
          <PopoverTrigger aria-label={t("device_info")} title={t("device_info")} className="flex h-5 items-center gap-1 rounded px-1 hover:bg-muted hover:text-foreground"><Smartphone className="size-3" />{platform === "fruity" ? "iOS" : "Android"}</PopoverTrigger>
          <PopoverContent keepMounted side="top" align="end" className="max-h-[80vh] w-[380px] overflow-auto p-0"><PopoverTitle className="sr-only">{t("device_info")}</PopoverTitle>{deviceMounted && (platform === "fruity" ? <FruityDevicePanel /> : <DroidDevicePanel />)}</PopoverContent>
        </Popover>}
        {pid && <span className="tabular-nums">PID {pid}</span>}
      </div>
    </footer>, container,
  );
}
