import io from "socket.io-client";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { useTranslation } from "react-i18next";
import { TriangleAlert, RefreshCw, Plus, Ellipsis, Smartphone, Monitor, Network } from "lucide-react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

interface Device {
  id: string;
  type: "usb" | "local" | "remote";
  removable: boolean;
  name: string;
}

export function Devices() {
  const [addMenuOpen, setAddMenuOpen] = useState(false);
  const [ipAddress, setIpAddress] = useState("");
  const { udid } = useParams();
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const {
    data: devices = [],
    isLoading: loading,
    isFetching,
    error,
    refetch,
  } = useQuery<Device[], Error>({
    queryKey: ["devices"],
    queryFn: async () => {
      const res = await fetch("/api/devices");
      if (!res.ok) {
        throw new Error(t("failed_to_fetch_devices"));
      }
      return res.json();
    },
  });

  const addDeviceMutation = useMutation({
    mutationFn: async (ip: string) => {
      const response = await fetch(`/api/devices/remote/${ip}`, {
        method: "PUT",
      });
      if (response.status !== 204) {
        throw new Error("Failed to add remote device");
      }
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["devices"] });
      setAddMenuOpen(false);
      setIpAddress("");
    },
    onError: (error) => {
      toast.error(error.message);
    },
  });

  const deleteDeviceMutation = useMutation({
    mutationFn: async (ip: string) => {
      const response = await fetch(`/api/devices/remote/${ip}`, {
        method: "DELETE",
      });
      if (!response.ok) {
        throw new Error("Failed to remove remote device");
      }
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["devices"] });
    },
    onError: (error) => {
      toast.error(error.message);
    },
  });

  const handleAddRemoteDevice = () => {
    if (!ipAddress.trim()) return;
    addDeviceMutation.mutate(ipAddress);
  };

  const handleDeleteRemoteDevice = (ip: string) => {
    deleteDeviceMutation.mutate(ip);
  };

  useEffect(() => {
    const socket = io("/devices").on("change", () => {
      queryClient.invalidateQueries({ queryKey: ["devices"] });
    });

    return () => {
      socket.disconnect();
    };
  }, [queryClient]);

  return (
    <>
      <div className="mb-2 flex h-8 items-center gap-1 px-2">
        <h2 className="mr-auto text-xs font-medium text-muted-foreground">{t("devices")}</h2>
        <Button variant="ghost"
          size="icon-sm"
          className="h-7 w-7"
          disabled={isFetching}
          aria-label={t("reload")}
          data-action="refresh" onClick={() => refetch()}
          title={t("reload")}
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? "animate-spin" : ""}`} />
        </Button>
        <DropdownMenu open={addMenuOpen} onOpenChange={setAddMenuOpen}>
          <DropdownMenuTrigger
            render={<Button variant="ghost" size="icon-sm" className="h-7 w-7" aria-label={t("add_device")} title={t("add_device")} />}
          >
            <Plus className="h-4 w-4" />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="w-64 p-4">
            <div className="space-y-3">
              <label htmlFor="remote-address" className="text-sm font-medium">
                {t("add_remote_device")}
              </label>
              <input
                id="remote-address"
                type="text"
                placeholder={t("ip_address")}
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleAddRemoteDevice();
                }}
                className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
              />
              <div className="flex gap-2">
                <Button
                  size="sm"
                  onClick={handleAddRemoteDevice}
                  disabled={addDeviceMutation.isPending || !ipAddress.trim()}
                >
                  {t("confirm")}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setAddMenuOpen(false);
                    setIpAddress("");
                  }}
                >
                  {t("cancel")}
                </Button>
              </div>
            </div>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      {error && <p role="alert" className="px-2 py-2 text-xs text-destructive">{error.message}</p>}
      {loading ? (
        <div role="status" aria-label={t("loading")} className="space-y-1">
          {Array.from({ length: 3 }, (_, i) => <div key={i} className="h-9 animate-pulse rounded-md bg-accent" />)}
        </div>
      ) : devices.length === 0 ? (
        <p className="text-sm text-muted-foreground text-center flex items-center justify-center gap-2">
          <TriangleAlert className="h-4 w-4" />
          {t("no_devices_found")}
        </p>
      ) : (
        <ul className="flex flex-col gap-1">
          {devices.map((device) => (
            <li key={device.id} className={`group flex min-w-0 items-center rounded-md ${udid === device.id ? "bg-accent text-accent-foreground" : "text-muted-foreground hover:bg-accent/50"}`}>
              <Link
                to={`/list/${device.id}/apps`}
                aria-current={udid === device.id ? "page" : undefined}
                className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md px-2.5 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                title={device.name || device.id}
              >
                {device.type === "usb" ? <Smartphone aria-hidden="true" className="h-4 w-4 shrink-0" /> : device.type === "remote" ? <Network aria-hidden="true" className="h-4 w-4 shrink-0" /> : <Monitor aria-hidden="true" className="h-4 w-4 shrink-0" />}
                <span className="truncate">{device.name || device.id}</span>
              </Link>
              {device.removable && (
                <DropdownMenu>
                  <DropdownMenuTrigger
                    render={
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`${t("actions")}: ${device.name || device.id}`}
                        className="mr-1 h-7 w-7 shrink-0"
                      />
                    }
                  >
                    <Ellipsis className="h-4 w-4" />
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuItem
                      onClick={() => handleDeleteRemoteDevice(device.id)}
                      className="text-destructive focus:text-destructive"
                    >
                      {t("disconnect")}
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              )}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
