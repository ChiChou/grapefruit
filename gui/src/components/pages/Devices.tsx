import io from "socket.io-client";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { useTranslation } from "react-i18next";
import { TriangleAlert, RefreshCw, Plus, Ellipsis, Smartphone, Monitor, Network } from "lucide-react";
import { useDevices } from "@/lib/use-devices";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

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

  const deleteDeviceMutation = useMutation({
    mutationFn: async (ip: string) => {
      const response = await fetch(`/api/devices/remote/${encodeURIComponent(ip)}`, {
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
        <AddDevice />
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
                      onClick={() => deleteDeviceMutation.mutate(device.id)}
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

function AddDevice() {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const host = String(data.get("host")).trim();
    if (!host || pending) return;
    setPending(true);
    try {
      const file = data.get("certificate");
      let certificate: string | undefined;
      if (file instanceof File && file.name) {
        if (!file.size || file.size > 48 * 1024) throw new Error(t("remote_bad_certificate"));
        certificate = (await file.text()).trim();
        if (!/^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----$/.test(certificate)) {
          throw new Error(t("remote_bad_certificate"));
        }
      }
      const response = await fetch(`/api/devices/remote/${encodeURIComponent(host)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          certificate,
          origin: String(data.get("origin")).trim() || undefined,
          token: data.get("token") || undefined,
        }),
      });
      if (!response.ok) throw new Error(t("remote_failed"));
      form.reset();
      setOpen(false);
      void client.invalidateQueries({ queryKey: ["devices"] });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : t("remote_failed"));
    } finally {
      setPending(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={<Button variant="ghost" size="icon-sm" className="h-7 w-7" aria-label={t("add_device")} title={t("add_device")} />}>
        <Plus className="h-4 w-4" />
      </DialogTrigger>
      <DialogContent initialFocus={false} className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("add_remote_device")}</DialogTitle>
          <DialogDescription>{t("remote_security_hint")}</DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" autoComplete="off" onSubmit={submit}>
          <label className="grid gap-1.5">
            {t("remote_host")}
            <Input autoFocus required id="remote-address" name="host" placeholder="192.168.1.20:27042" />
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
            <Button type="submit" disabled={pending}>{t("confirm")}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
