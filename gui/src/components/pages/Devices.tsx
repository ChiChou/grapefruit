import io from "socket.io-client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { TriangleAlert, RefreshCw, Plus, Ellipsis, Smartphone, Monitor, Network } from "lucide-react";

import { useDevices } from "@/lib/use-devices";
import type { Device } from "@/types/device";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle, DialogTrigger,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

const certificatePattern = /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----$/;

function DeviceIcon({ type }: { type: Device["type"] }) {
  const Icon = type === "usb" ? Smartphone : type === "remote" ? Network : Monitor;
  return <Icon aria-hidden="true" className="h-4 w-4 shrink-0" />;
}

export function Devices() {
  const { udid } = useParams();
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const {
    data: devices = [],
    isLoading: loading,
    isFetching,
    error,
    refetch,
  } = useDevices();

  const removeDevice = useMutation({
    mutationFn: async (id: string) => {
      const response = await fetch(`/api/devices/remote/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      if (!response.ok) throw new Error(t("remote_remove_failed"));
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["devices"] });
    },
    onError: (error) => {
      toast.error(error.message);
    },
  });

  useEffect(() => {
    const socket = io("/devices").on("change", () => {
      void queryClient.invalidateQueries({ queryKey: ["devices"] });
    });
    return () => {
      socket.disconnect();
    };
  }, [queryClient]);

  return (
    <>
      <div className="mb-2 flex h-8 items-center gap-1 px-2">
        <h2 className="mr-auto text-xs font-medium text-muted-foreground">{t("devices")}</h2>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          className="h-7 w-7"
          disabled={isFetching}
          aria-label={t("reload")}
          data-action="refresh"
          onClick={() => refetch()}
          title={t("reload")}
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? "animate-spin" : ""}`} />
        </Button>
        <AddDevice />
      </div>
      {error && <p role="alert" className="px-2 py-2 text-xs text-destructive">{error.message}</p>}
      {loading ? (
        <div role="status" aria-label={t("loading")} className="space-y-1">
          {Array.from({ length: 3 }, (_, i) => <div key={i} className="h-9 animate-pulse rounded-md bg-accent" />)}
        </div>
      ) : devices.length === 0 ? (
        <p className="flex items-center justify-center gap-2 text-center text-sm text-muted-foreground">
          <TriangleAlert className="h-4 w-4" />
          {t("no_devices_found")}
        </p>
      ) : (
        <ul className="flex flex-col gap-1">
          {devices.map((device) => {
            const label = device.name || device.id;
            const active = udid === device.id;
            return (
              <li key={device.id} className={`group flex min-w-0 items-center rounded-md ${active ? "bg-accent text-accent-foreground" : "text-muted-foreground hover:bg-accent/50"}`}>
                <Link
                  to={`/list/${encodeURIComponent(device.id)}/apps`}
                  aria-current={active ? "page" : undefined}
                  className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md px-2.5 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                  title={label}
                >
                  <DeviceIcon type={device.type} />
                  <span className="truncate">{label}</span>
                </Link>
                {device.removable && (
                  <DropdownMenu>
                    <DropdownMenuTrigger
                      render={
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          aria-label={`${t("actions")}: ${label}`}
                          className="mr-1 h-7 w-7 shrink-0"
                        />
                      }
                    >
                      <Ellipsis className="h-4 w-4" />
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem
                        disabled={removeDevice.isPending}
                        onClick={() => removeDevice.mutate(device.id)}
                        className="text-destructive focus:text-destructive"
                      >
                        {t("disconnect")}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </>
  );
}

function AddDevice() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const hostInput = useRef<HTMLInputElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const addDevice = useMutation({
    mutationFn: async (device: { host: string; certificate?: string; origin?: string; token?: string }) => {
      const { host, ...options } = device;
      const response = await fetch(`/api/devices/remote/${encodeURIComponent(host)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(options),
      });
      if (!response.ok) throw new Error(t("remote_failed"));
    },
    onSuccess: () => {
      formRef.current?.reset();
      setOpen(false);
      void queryClient.invalidateQueries({ queryKey: ["devices"] });
    },
    onError: (error) => {
      toast.error(error.message);
    },
  });

  function handleOpenChange(next: boolean) {
    if (!next) formRef.current?.reset();
    setOpen(next);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (addDevice.isPending) return;
    const data = new FormData(event.currentTarget);
    const host = String(data.get("host") ?? "").trim();
    if (!host) return;
    try {
      const file = data.get("certificate");
      let certificate: string | undefined;
      if (file instanceof File && file.name) {
        if (!file.size || file.size > 48 * 1024) throw new Error(t("remote_bad_certificate"));
        certificate = (await file.text()).trim();
        if (!certificatePattern.test(certificate)) throw new Error(t("remote_bad_certificate"));
      }
      addDevice.mutate({
        host,
        certificate,
        origin: String(data.get("origin") ?? "").trim() || undefined,
        token: String(data.get("token") ?? "") || undefined,
      });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : t("remote_failed"));
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger render={<Button variant="ghost" size="icon-sm" className="h-7 w-7" aria-label={t("add_device")} title={t("add_device")} />}>
        <Plus className="h-4 w-4" />
      </DialogTrigger>
      <DialogContent initialFocus={hostInput} className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("add_remote_device")}</DialogTitle>
          <DialogDescription>{t("remote_security_hint")}</DialogDescription>
        </DialogHeader>
        <form ref={formRef} className="grid gap-4" autoComplete="off" onSubmit={submit}>
          <label className="grid gap-1.5">
            {t("remote_host")}
            <Input ref={hostInput} required name="host" placeholder="192.168.1.20:27042" />
          </label>
          <label className="grid gap-1.5">
            {t("remote_certificate")}
            <Input type="file" name="certificate" accept=".pem,.crt,.cer" />
          </label>
          <label className="grid gap-1.5">
            {t("remote_origin")}
            <Input name="origin" spellCheck={false} placeholder="https://igf.example.com" />
          </label>
          <label className="grid gap-1.5">
            {t("remote_token")}
            <Input type="password" autoComplete="new-password" name="token" />
          </label>
          <DialogFooter>
            <DialogClose render={<Button variant="outline" type="button" />}>{t("cancel")}</DialogClose>
            <Button type="submit" disabled={addDevice.isPending}>{t("confirm")}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
